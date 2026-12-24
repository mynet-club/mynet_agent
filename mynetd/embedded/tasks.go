package embedded

import (
	"context"

	"github.com/mynet-club/mynet_agent/mynetd/lifecycle"
)

// Tasks keeps the existing mobile bridge API.
type Tasks = lifecycle.Tasks

func NewTasks() *Tasks { return lifecycle.New(context.Background()) }
