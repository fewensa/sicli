package aityprt

import (
	"fmt"

	"github.com/fewensa/sicli/services/aityp"
	"github.com/pb33f/libopenapi"
	restish "github.com/rest-sh/restish/v2"
)

const imagePath = "/api/v1/image"

type specLoader struct{}

func (specLoader) Priority() int { return 100 }

func (specLoader) Detect(_ string, body []byte) bool {
	return string(body) == aityp.OpenAPI()
}

func (specLoader) LoadWithOptions(body []byte, _ restish.LoadOptions) (*restish.APISpec, error) {
	doc, err := libopenapi.NewDocument(body)
	if err != nil {
		return nil, err
	}
	model, err := doc.BuildV3Model()
	if err != nil {
		return nil, err
	}
	item, ok := model.Model.Paths.PathItems.Get(imagePath)
	if !ok || item.Get == nil {
		return nil, fmt.Errorf("embedded OpenAPI is missing GET %s", imagePath)
	}
	for _, param := range item.Get.Parameters {
		if param.In == "query" && param.Name == "search" {
			// Restish generates required parameters as positional arguments.
			// Expose this one as --search and require it before sending the request.
			param.Required = nil
			return &restish.APISpec{ContentType: "application/json", Raw: body, Document: doc}, nil
		}
	}
	return nil, fmt.Errorf("embedded OpenAPI is missing the image search parameter")
}
