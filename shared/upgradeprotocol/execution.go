package upgradeprotocol

type ExecuteRequest struct {
	PlanID     string `json:"plan_id,omitempty"`
	Generation string `json:"generation,omitempty"`
	Key        string `json:"idempotency_key,omitempty"`
	Channel    string `json:"channel,omitempty"`
	Package    string `json:"package,omitempty"`
	Confirmed  bool   `json:"confirmed"`
}
