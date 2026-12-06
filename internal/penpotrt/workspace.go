package penpotrt

import (
	"context"
	"fmt"
	"net/url"
)

type team struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	IsDefault      bool   `json:"isDefault"`
	KebabIsDefault bool   `json:"is-default,omitempty"`
}

type filePage struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type fileSummary struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	ProjectID string     `json:"projectId"`
	Revn      int        `json:"revn"`
	Vern      int        `json:"vern"`
	Pages     []filePage `json:"pages"`
}

type fileRecord struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	ProjectID      string `json:"projectId"`
	KebabProjectID string `json:"project-id"`
	Revn           int    `json:"revn"`
	Vern           int    `json:"vern"`
	Data           struct {
		Pages           []string            `json:"pages"`
		PagesIndex      map[string]filePage `json:"pagesIndex"`
		KebabPagesIndex map[string]filePage `json:"pages-index"`
	} `json:"data"`
}

func (f fileRecord) summary() fileSummary {
	projectID := f.ProjectID
	if projectID == "" {
		projectID = f.KebabProjectID
	}
	pages := make([]filePage, 0, len(f.Data.Pages))
	for _, id := range f.Data.Pages {
		page, ok := f.Data.PagesIndex[id]
		if !ok {
			page = f.Data.KebabPagesIndex[id]
		}
		pages = append(pages, filePage{ID: id, Name: page.Name})
	}
	return fileSummary{f.ID, f.Name, projectID, f.Revn, f.Vern, pages}
}

func (c rpcClient) teams(ctx context.Context) ([]team, error) {
	teams := []team{}
	if err := c.call(ctx, "get-teams", struct{}{}, &teams); err != nil {
		return nil, err
	}
	for i := range teams {
		teams[i].IsDefault = teams[i].IsDefault || teams[i].KebabIsDefault
		teams[i].KebabIsDefault = false
	}
	return teams, nil
}

func (c rpcClient) defaultTeam(ctx context.Context) (string, error) {
	teams, err := c.teams(ctx)
	if err != nil {
		return "", err
	}
	for _, team := range teams {
		if team.IsDefault && team.ID != "" {
			return team.ID, nil
		}
	}
	if len(teams) == 1 && teams[0].ID != "" {
		return teams[0].ID, nil
	}
	return "", fmt.Errorf("Penpot has no default team; specify --team-id")
}

func (c rpcClient) projectTeam(ctx context.Context, projectID string) (string, error) {
	if projectID == "" {
		return "", fmt.Errorf("Penpot file has no project ID")
	}
	teams, err := c.teams(ctx)
	if err != nil {
		return "", err
	}
	for _, team := range teams {
		if team.ID == "" {
			continue
		}
		var projects []struct {
			ID string `json:"id"`
		}
		if err := c.call(ctx, "get-projects", map[string]string{"team-id": team.ID}, &projects); err != nil {
			return "", err
		}
		for _, project := range projects {
			if project.ID == projectID {
				return team.ID, nil
			}
		}
	}
	return "", fmt.Errorf("Penpot project was not found in any team")
}

type workspace struct {
	FileID       string `json:"file_id"`
	PageID       string `json:"page_id"`
	WorkspaceURL string `json:"workspace_url"`
}

func workspaceURL(base, teamID, projectID, fileID, pageID string) string {
	return base + "/#/workspace?team-id=" + url.QueryEscape(teamID) +
		"&project-id=" + url.QueryEscape(projectID) + "&file-id=" + url.QueryEscape(fileID) +
		"&page-id=" + url.QueryEscape(pageID)
}

func (c rpcClient) getFile(ctx context.Context, id string) (fileSummary, error) {
	var file fileRecord
	if err := c.call(ctx, "get-file", map[string]string{"id": id}, &file); err != nil {
		return fileSummary{}, err
	}
	if file.ID != id {
		return fileSummary{}, fmt.Errorf("Penpot returned a different file ID")
	}
	return file.summary(), nil
}

func (c rpcClient) resolveWorkspace(ctx context.Context, fileID, pageID string) (workspace, error) {
	file, err := c.getFile(ctx, fileID)
	if err != nil {
		return workspace{}, err
	}
	if pageID == "" && len(file.Pages) > 0 {
		pageID = file.Pages[0].ID
	}
	if pageID == "" {
		return workspace{}, fmt.Errorf("Penpot file has no page ID")
	}
	teamID, err := c.projectTeam(ctx, file.ProjectID)
	if err != nil {
		return workspace{}, err
	}
	return workspace{fileID, pageID, workspaceURL(c.base, teamID, file.ProjectID, fileID, pageID)}, nil
}

func (c rpcClient) createFile(ctx context.Context, projectID, name string) (any, error) {
	teamID, err := c.projectTeam(ctx, projectID)
	if err != nil {
		return nil, err
	}
	var record fileRecord
	if err := c.call(ctx, "create-file", map[string]string{"project-id": projectID, "name": name}, &record); err != nil {
		return nil, err
	}
	file := record.summary()
	if file.ID == "" || len(file.Pages) == 0 || file.Pages[0].ID == "" {
		return nil, fmt.Errorf("Penpot created a file but returned no file or page ID")
	}
	pageID := file.Pages[0].ID
	return struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		ProjectID    string `json:"projectId"`
		PageID       string `json:"pageId"`
		WorkspaceURL string `json:"workspace_url"`
	}{file.ID, file.Name, projectID, pageID, workspaceURL(c.base, teamID, projectID, file.ID, pageID)}, nil
}
