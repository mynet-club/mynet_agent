package mynet

import "testing"

func TestProbePolicyStatus(t *testing.T) {
	const idle = "暂无探测任务，等待心跳刷新"
	const expired = "策略已过期或超出有效期"
	for _, tc := range []struct {
		count int
		left  int64
		want  string
	}{
		{0, -1, idle}, {0, 5, idle}, {0, 46, expired}, {1, 0, expired}, {1, 46, expired}, {2, 45, "策略包含 2 对节点，剩余 45 秒"},
	} {
		if got := probePolicyStatus(tc.count, tc.left); got != tc.want {
			t.Errorf("%+v got %q", tc, got)
		}
	}
}
