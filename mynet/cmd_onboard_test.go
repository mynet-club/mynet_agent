package mynet

import (
	"bufio"
	"bytes"
	"errors"
	"strings"
	"testing"
)

type fakeOnboardAPI struct {
	loginCred   *Credential
	loginErr    error
	tenants     []tenantEntry
	tenantErr   error
	nodes       []onboardNode
	nodesErr    error
	bindErrs    map[string]error
	autoCreated onboardNode
	autoErr     error

	loginCalls   []string
	bindCalls    []string
	autoCalls    []string
	lastMachine  string
	loginPass    string
	loginTenants []string
}

func (f *fakeOnboardAPI) Login(email, password string) (*Credential, error) {
	f.loginCalls = append(f.loginCalls, email)
	f.loginPass = password
	if f.loginErr != nil {
		return nil, f.loginErr
	}
	if f.loginCred == nil {
		return &Credential{UserEmail: email, Token: "tok"}, nil
	}
	return f.loginCred, nil
}
func (f *fakeOnboardAPI) Tenants(cred *Credential) ([]tenantEntry, error) {
	f.loginTenants = append(f.loginTenants, cred.TenantID)
	return f.tenants, f.tenantErr
}
func (f *fakeOnboardAPI) Nodes(cred *Credential) ([]onboardNode, error) {
	return f.nodes, f.nodesErr
}
func (f *fakeOnboardAPI) BindMachine(cred *Credential, nodeID, machineID string) error {
	f.lastMachine = machineID
	f.bindCalls = append(f.bindCalls, nodeID)
	if err := f.bindErrs[nodeID]; err != nil {
		return err
	}
	return nil
}
func (f *fakeOnboardAPI) AutoCreate(cred *Credential, nodeName, vpnType, machineID string) (onboardNode, error) {
	f.lastMachine = machineID
	f.autoCalls = append(f.autoCalls, nodeName+"/"+vpnType)
	if f.autoErr != nil {
		return onboardNode{}, f.autoErr
	}
	if f.autoCreated.ID != "" {
		return f.autoCreated, nil
	}
	return onboardNode{ID: "9000000000000001", Name: nodeName, VPNType: vpnType}, nil
}

func newOnboardTestSession(t *testing.T, input string, api onboardAPI) (*onboardSession, *bytes.Buffer, *[]string) {
	t.Helper()
	t.Setenv("MYNET_HOME", t.TempDir())
	var out bytes.Buffer
	s := &onboardSession{
		in:        bufio.NewReader(strings.NewReader(input)),
		out:       &out,
		api:       api,
		machineID: "v1:0123456789abcdef0123456789abcdef",
		hostname:  "test-host",
	}
	s.readSecret = func() (string, error) { return s.readLine() }
	var calls []string
	s.runSteps = func(tenant string, node onboardNode) error {
		calls = append(calls, tenant+"|"+node.ID+"|"+node.VPNType)
		return nil
	}
	return s, &out, &calls
}

func TestOnboardSelectsExistingNodeAfterLogin(t *testing.T) {
	api := &fakeOnboardAPI{
		tenants: []tenantEntry{{ID: "t1", Name: "默认网络区"}},
		nodes:   []onboardNode{{ID: "101", Name: "router", VPNType: "gnb", IP: "10.1.0.2"}},
	}
	s, out, calls := newOnboardTestSession(t, "me@example.com\nhunter2\n1\n", api)

	if rc := s.run(); rc != 0 {
		t.Fatalf("rc=%d out=%s", rc, out.String())
	}
	if len(api.loginCalls) != 1 || api.loginCalls[0] != "me@example.com" || api.loginPass != "hunter2" {
		t.Fatalf("login calls=%v pass=%q", api.loginCalls, api.loginPass)
	}
	if len(api.bindCalls) != 1 || api.bindCalls[0] != "101" {
		t.Fatalf("bind calls=%v", api.bindCalls)
	}
	if api.lastMachine != s.machineID {
		t.Fatalf("machine_id=%q want %q", api.lastMachine, s.machineID)
	}
	if len(*calls) != 1 || (*calls)[0] != "t1|101|gnb" {
		t.Fatalf("steps=%v out=%s", *calls, out.String())
	}
	cred := LoadCredential()
	if cred == nil || cred.TenantID != "t1" || cred.UserEmail != "me@example.com" {
		t.Fatalf("credential not persisted: %+v", cred)
	}
	if !strings.Contains(out.String(), "配置完成") {
		t.Fatalf("missing success message: %s", out.String())
	}
}

func TestOnboardCreatesNodeWhenNoCloudNodes(t *testing.T) {
	api := &fakeOnboardAPI{
		tenants:     []tenantEntry{{ID: "t1", Name: "默认网络区"}},
		autoCreated: onboardNode{ID: "202", Name: "my-box", VPNType: "wireguard", IP: "10.1.0.3"},
	}
	// 邮箱 / 密码 / 节点名 / VPN 类型
	s, out, calls := newOnboardTestSession(t, "me@example.com\npw\nmy-box\nwireguard\n", api)

	if rc := s.run(); rc != 0 {
		t.Fatalf("rc=%d out=%s", rc, out.String())
	}
	if len(api.autoCalls) != 1 || api.autoCalls[0] != "my-box/wireguard" {
		t.Fatalf("auto calls=%v", api.autoCalls)
	}
	if len(*calls) != 1 || (*calls)[0] != "t1|202|wireguard" {
		t.Fatalf("steps=%v", *calls)
	}
}

func TestOnboardOffersCreateAfterOnlineBindConflict(t *testing.T) {
	api := &fakeOnboardAPI{
		tenants: []tenantEntry{{ID: "t1", Name: "默认网络区"}},
		nodes: []onboardNode{
			{ID: "101", Name: "busy", VPNType: "gnb"},
			{ID: "102", Name: "free", VPNType: "gnb"},
		},
		bindErrs: map[string]error{
			"101": errors.New("该节点最近 3 分钟内仍在线，暂时无法部署。请先停止原设备连接后重试。"),
		},
	}
	// 先选 1（绑定被拒），再选 2（绑定成功）
	s, out, calls := newOnboardTestSession(t, "me@example.com\npw\n1\n2\n", api)

	if rc := s.run(); rc != 0 {
		t.Fatalf("rc=%d out=%s", rc, out.String())
	}
	if len(api.bindCalls) != 2 || api.bindCalls[0] != "101" || api.bindCalls[1] != "102" {
		t.Fatalf("bind calls=%v", api.bindCalls)
	}
	if len(*calls) != 1 || (*calls)[0] != "t1|102|gnb" {
		t.Fatalf("steps=%v out=%s", *calls, out.String())
	}
	if !strings.Contains(out.String(), "仍在线") {
		t.Fatalf("conflict message must be shown to the user: %s", out.String())
	}
}

func TestOnboardCanCreateAfterChoosingN(t *testing.T) {
	api := &fakeOnboardAPI{
		tenants:     []tenantEntry{{ID: "t1", Name: "默认网络区"}},
		nodes:       []onboardNode{{ID: "101", Name: "router", VPNType: "gnb"}},
		autoCreated: onboardNode{ID: "303", Name: "new-one", VPNType: "gnb"},
	}
	// 选择 n → 输入名称 → 回车用默认 gnb
	s, out, calls := newOnboardTestSession(t, "me@example.com\npw\nn\nnew-one\n\n", api)
	if rc := s.run(); rc != 0 {
		t.Fatalf("rc=%d out=%s", rc, out.String())
	}
	if len(api.bindCalls) != 0 || len(api.autoCalls) != 1 || api.autoCalls[0] != "new-one/gnb" {
		t.Fatalf("bind=%v auto=%v", api.bindCalls, api.autoCalls)
	}
	if len(*calls) != 1 || (*calls)[0] != "t1|303|gnb" {
		t.Fatalf("steps=%v", *calls)
	}
}

func TestOnboardRetriesLoginAndQuitOnEOF(t *testing.T) {
	api := &fakeOnboardAPI{
		loginErr: errors.New("账号或密码错误"),
		tenants:  []tenantEntry{{ID: "t1", Name: "默认网络区"}},
	}
	// 登录失败 → y 重试 → 又失败 → n 取消
	s, out, calls := newOnboardTestSession(t, "a@b.c\nbad\ny\na@b.c\nbad\nn\n", api)
	if rc := s.run(); rc != 1 {
		t.Fatalf("rc=%d out=%s", rc, out.String())
	}
	if len(api.loginCalls) != 2 || len(*calls) != 0 {
		t.Fatalf("login=%d steps=%v", len(api.loginCalls), *calls)
	}
	if !strings.Contains(out.String(), "账号或密码错误") {
		t.Fatalf("missing login error: %s", out.String())
	}
}

func TestOnboardQuitAtSelectionWritesNothing(t *testing.T) {
	api := &fakeOnboardAPI{
		tenants: []tenantEntry{{ID: "t1", Name: "默认网络区"}},
		nodes:   []onboardNode{{ID: "101", Name: "router", VPNType: "gnb"}},
	}
	s, out, calls := newOnboardTestSession(t, "me@example.com\npw\nq\n", api)
	if rc := s.run(); rc != 1 {
		t.Fatalf("rc=%d out=%s", rc, out.String())
	}
	if len(api.bindCalls) != 0 || len(*calls) != 0 {
		t.Fatalf("quit must not bind/start: bind=%v steps=%v", api.bindCalls, *calls)
	}
}

func TestOnboardStepsMatchConfigConnectContract(t *testing.T) {
	steps := onboardSteps("t1", onboardNode{ID: "101", VPNType: "wireguard"})
	got := make([]string, 0, len(steps))
	for _, st := range steps {
		got = append(got, strings.Join(st.args, " "))
	}
	want := []string{
		"setup --online --tenant t1 --node-id 101 --vpn-type wireguard",
		"config keys ensure --json",
		"config keys sync --connect --json",
		"config pull --download-only --json",
		"apply --active",
		"service start wireguard",
		"apply --auto",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("steps:\n%s", strings.Join(got, "\n"))
	}
}

func TestOpenwrtWizardURL(t *testing.T) {
	if got := openwrtWizardURL("192.168.1.1"); got != "http://192.168.1.1/cgi-bin/luci/admin/services/mynet/wizard" {
		t.Fatalf("url=%s", got)
	}
	if got := openwrtWizardURL(""); got != "http://<路由器IP>/cgi-bin/luci/admin/services/mynet/wizard" {
		t.Fatalf("empty ip url=%s", got)
	}
	var b bytes.Buffer
	printOpenWrtBrowserGuide(&b, "10.0.0.1")
	if !strings.Contains(b.String(), "http://10.0.0.1/cgi-bin/luci/admin/services/mynet/wizard") {
		t.Fatalf("guide missing url: %s", b.String())
	}
}
