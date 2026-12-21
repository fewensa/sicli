package registry

type Service struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Command string `json:"command"`
}

func Services() []Service {
	return []Service{
		{ID: "hast", Name: "Hast AIP", Status: "active", Command: "hast"},
		{ID: "openpencil", Name: "OpenPencil Cloud", Status: "active", Command: "openpencil"},
		{ID: "penpot", Name: "Penpot", Status: "active", Command: "penpot"},
		{ID: "paseo-bridge", Name: "Paseo Bridge", Status: "active", Command: "paseo-bridge"},
		{ID: "aityp", Name: "Dodo Container Mirror", Status: "active", Command: "aityp"},
		{ID: "netcup", Name: "Netcup SCP", Status: "active", Command: "netcup"},
	}
}
