package main

import (
	"encoding/json"
	"fmt"
)

func (m *upgradeManager) Plan(channel, product string) (any, error) {
	args := []string{"update", "--plan"}
	if channel != "" {
		args = append(args, "--channel", channel)
	}
	if product != "" {
		args = append(args, "--component", product)
	}
	out, err := m.ops(args)
	if err != nil {
		return nil, err
	}
	response, _ := out.(map[string]any)
	stdout, _ := response["stdout"].(string)
	var plan struct {
		ID string `json:"plan_id"`
	}
	if err = json.Unmarshal([]byte(stdout), &plan); err != nil || plan.ID == "" {
		return nil, fmt.Errorf("invalid upgrade plan response")
	}
	return json.RawMessage(stdout), nil
}
