package cmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"honeyghost/cli/internal/api"
	"honeyghost/cli/internal/model"
	"honeyghost/cli/internal/render"
)

type fakeRoleService struct {
	list       func(context.Context, model.RoleScope) ([]model.Role, error)
	processes  func(context.Context, uint32) (model.ProcessSet, error)
	contextIDs func(context.Context, uint32) ([]uint32, error)
	stats      func(context.Context) (model.RoleStats, error)
	which      func(context.Context, uint32) (uint32, bool, error)
}

func (f fakeRoleService) List(ctx context.Context, scope model.RoleScope) ([]model.Role, error) {
	return f.list(ctx, scope)
}

func (f fakeRoleService) Processes(ctx context.Context, id uint32) (model.ProcessSet, error) {
	return f.processes(ctx, id)
}

func (f fakeRoleService) ContextIDs(ctx context.Context, id uint32) ([]uint32, error) {
	return f.contextIDs(ctx, id)
}

func (f fakeRoleService) Stats(ctx context.Context) (model.RoleStats, error) {
	return f.stats(ctx)
}

func (f fakeRoleService) Which(ctx context.Context, pid uint32) (uint32, bool, error) {
	return f.which(ctx, pid)
}

type fakeContextService struct {
	exceptionIDs func(context.Context) ([]uint32, error)
	extraIDs     func(context.Context) ([]uint32, error)
	processes    func(context.Context, uint32) (model.ProcessSet, error)
	stats        func(context.Context) (model.ContextStats, error)
	which        func(context.Context, uint32) (uint32, bool, error)
}

func (f fakeContextService) ExceptionIDs(ctx context.Context) ([]uint32, error) {
	return f.exceptionIDs(ctx)
}

func (f fakeContextService) ExtraIDs(ctx context.Context) ([]uint32, error) {
	return f.extraIDs(ctx)
}

func (f fakeContextService) Processes(ctx context.Context, id uint32) (model.ProcessSet, error) {
	return f.processes(ctx, id)
}

func (f fakeContextService) Stats(ctx context.Context) (model.ContextStats, error) {
	return f.stats(ctx)
}

func (f fakeContextService) Which(ctx context.Context, pid uint32) (uint32, bool, error) {
	return f.which(ctx, pid)
}

type fakeProcessService struct {
	stats func(context.Context) (model.ProcessStats, error)
}

func (f fakeProcessService) Stats(ctx context.Context) (model.ProcessStats, error) {
	return f.stats(ctx)
}

type fakeEventService struct {
	subscribe func(context.Context, model.RuntimeSelector,
		[]model.Subtype) (api.EventStream, error)
	stats   func(context.Context) (model.PipelineStats, error)
	gotOpts *api.SubscribeOptions
}

func (f fakeEventService) Subscribe(ctx context.Context, sel model.RuntimeSelector,
	subtypes []model.Subtype, opts api.SubscribeOptions) (api.EventStream, error) {
	if f.gotOpts != nil {
		*f.gotOpts = opts
	}
	return f.subscribe(ctx, sel, subtypes)
}

func (f fakeEventService) Stats(ctx context.Context) (model.PipelineStats, error) {
	if f.stats == nil {
		return model.PipelineStats{}, nil
	}
	return f.stats(ctx)
}

type fakeEventStream struct {
	items  []model.StreamItem
	endErr error
	closed bool
}

func (s *fakeEventStream) Recv() (model.StreamItem, error) {
	if len(s.items) > 0 {
		item := s.items[0]
		s.items = s.items[1:]
		return item, nil
	}
	if s.endErr != nil {
		return model.StreamItem{}, s.endErr
	}
	return model.StreamItem{}, io.EOF
}

func (s *fakeEventStream) Close() error {
	s.closed = true
	return nil
}

func executeWithServices(t *testing.T, svcs api.Services, args ...string) (string, string, error) {
	t.Helper()
	return executeWithDial(t, func(context.Context, string) (api.Services, io.Closer, error) {
		return svcs, io.NopCloser(strings.NewReader("")), nil
	}, args...)
}

func executeWithDial(t *testing.T, dial DialFunc, args ...string) (string, string, error) {
	t.Helper()
	t.Setenv("HGHOST_SOCKET", "")
	app := NewApp(dial)
	out, errOut := new(bytes.Buffer), new(bytes.Buffer)
	root := NewRootCommand(app, testBuild)
	root.SetOut(out)
	root.SetErr(errOut)
	root.SetArgs(args)
	err := root.ExecuteContext(context.Background())
	return out.String(), errOut.String(), err
}

func executeWithoutDial(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	t.Setenv("HGHOST_SOCKET", "")
	app := NewApp(func(context.Context, string) (api.Services, io.Closer, error) {
		t.Fatalf("dial must not be called for %v", args)
		return api.Services{}, nil, nil
	})
	out, errOut := new(bytes.Buffer), new(bytes.Buffer)
	root := NewRootCommand(app, testBuild)
	root.SetOut(out)
	root.SetErr(errOut)
	root.SetArgs(args)
	err := root.ExecuteContext(context.Background())
	return out.String(), errOut.String(), err
}

func TestRoleListTable(t *testing.T) {
	var gotScope model.RoleScope
	svcs := api.Services{Roles: fakeRoleService{
		list: func(_ context.Context, scope model.RoleScope) ([]model.Role, error) {
			gotScope = scope
			return []model.Role{{ID: 3, Label: "ssh"}}, nil
		},
	}}
	out, errOut, err := executeWithServices(t, svcs, "role", "list")
	if err != nil {
		t.Fatalf("role list: %v", err)
	}
	if gotScope != model.RoleScopeSupervision {
		t.Errorf("scope = %v, want supervision", gotScope)
	}
	want := "ID  LABEL\n3   ssh\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
}

func TestRoleListAllJSON(t *testing.T) {
	var gotScope model.RoleScope
	svcs := api.Services{Roles: fakeRoleService{
		list: func(_ context.Context, scope model.RoleScope) ([]model.Role, error) {
			gotScope = scope
			return []model.Role{{ID: 3, Label: "ssh"}}, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "role", "list", "--all", "-o", "json")
	if err != nil {
		t.Fatalf("role list: %v", err)
	}
	if gotScope != model.RoleScopeAll {
		t.Errorf("scope = %v, want all", gotScope)
	}
	want := "[\n  {\n    \"role_id\": 3,\n    \"role_label\": \"ssh\"\n  }\n]\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

func TestRoleListIgnored(t *testing.T) {
	var gotScope model.RoleScope
	svcs := api.Services{Roles: fakeRoleService{
		list: func(_ context.Context, scope model.RoleScope) ([]model.Role, error) {
			gotScope = scope
			return []model.Role{{ID: 9, Label: "cron.service"}}, nil
		},
	}}
	out, errOut, err := executeWithServices(t, svcs, "role", "list", "--ignored")
	if err != nil {
		t.Fatalf("role list: %v", err)
	}
	if gotScope != model.RoleScopeIgnored {
		t.Errorf("scope = %v, want ignored", gotScope)
	}
	want := "ID  LABEL\n9   cron.service\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}

	if _, _, err := executeWithServices(t, svcs, "role", "list", "-i"); err != nil {
		t.Fatalf("role list -i: %v", err)
	}
	if gotScope != model.RoleScopeIgnored {
		t.Errorf("-i: scope = %v, want ignored", gotScope)
	}
}

func TestRoleListAllIgnoredConflict(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		list: func(context.Context, model.RoleScope) ([]model.Role, error) {
			t.Fatalf("list must not be called when --all and --ignored are combined")
			return nil, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "role", "list", "--all", "--ignored")
	if err == nil {
		t.Fatal("expected an error")
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if code := ExitCode(err, false); code != 2 {
		t.Errorf("ExitCode = %d, want 2", code)
	}
	if !strings.Contains(err.Error(), "none of the others can be") {
		t.Errorf("error = %q, want mutually exclusive flag error", err.Error())
	}
}

func TestRoleListEmpty(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		list: func(context.Context, model.RoleScope) ([]model.Role, error) {
			return []model.Role{}, nil
		},
	}}
	out, errOut, err := executeWithServices(t, svcs, "role", "list")
	if err != nil {
		t.Fatalf("role list: %v", err)
	}
	if out != "ID  LABEL\n" {
		t.Errorf("stdout = %q, want header only", out)
	}
	if errOut != "no matching entries\n" {
		t.Errorf("stderr = %q, want no matching entries", errOut)
	}

	out, errOut, err = executeWithServices(t, svcs, "role", "list", "-o", "json")
	if err != nil {
		t.Fatalf("role list json: %v", err)
	}
	if out != "[]\n" {
		t.Errorf("json stdout = %q, want []", out)
	}
	if errOut != "" {
		t.Errorf("json stderr = %q, want empty", errOut)
	}
}

func TestRoleListError(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		list: func(context.Context, model.RoleScope) ([]model.Role, error) {
			return nil, &api.StatusError{Op: "GetRoles", Kind: api.ErrorUnavailable, Message: "boom"}
		},
	}}
	out, _, err := executeWithServices(t, svcs, "role", "list")
	if err == nil {
		t.Fatal("expected an error")
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}
	if !strings.Contains(err.Error(), "cannot connect to the CLI service") {
		t.Errorf("error = %q, want mapped Unavailable message", err.Error())
	}
}

func TestRoleStats(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		stats: func(context.Context) (model.RoleStats, error) {
			return model.RoleStats{
				Rejected:      uint64Ptr(0),
				OwnerConflict: uint64Ptr(2),
				BindDeferred:  uint64Ptr(3),
			}, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "role", "stats")
	if err != nil {
		t.Fatalf("role stats: %v", err)
	}
	for _, line := range []string{
		"COUNTER", "rejected", "0", "unknown_instance", "-", "owner_conflict", "2",
		"bind_deferred", "3",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("stdout missing %q:\n%s", line, out)
		}
	}
}

func TestRoleWhich(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		which: func(_ context.Context, pid uint32) (uint32, bool, error) {
			if pid != 1234 {
				t.Errorf("pid = %d, want 1234", pid)
			}
			return 7, true, nil
		},
	}}
	out, errOut, err := executeWithServices(t, svcs, "role", "which", "1234")
	if err != nil {
		t.Fatalf("role which: %v", err)
	}
	if out != "7\n" {
		t.Errorf("stdout = %q, want 7", out)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}

	out, _, err = executeWithServices(t, svcs, "role", "which", "1234", "-o", "json")
	if err != nil {
		t.Fatalf("role which json: %v", err)
	}
	if want := "{\n  \"role_id\": 7\n}\n"; out != want {
		t.Errorf("json stdout = %q, want %q", out, want)
	}
}

func TestRoleWhichNotFound(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		which: func(context.Context, uint32) (uint32, bool, error) {
			return 0, false, nil
		},
	}}
	out, errOut, err := executeWithServices(t, svcs, "role", "which", "1234")
	if err != nil {
		t.Fatalf("role which: %v", err)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if errOut != "pid 1234 has no role\n" {
		t.Errorf("stderr = %q, want pid hint", errOut)
	}

	out, errOut, err = executeWithServices(t, svcs, "role", "which", "1234", "-o", "json")
	if err != nil {
		t.Fatalf("role which json: %v", err)
	}
	if want := "{\n  \"role_id\": null\n}\n"; out != want {
		t.Errorf("json stdout = %q, want %q", out, want)
	}
	if errOut != "" {
		t.Errorf("json stderr = %q, want empty", errOut)
	}
}

func TestRoleShowByID(t *testing.T) {
	var scope model.RoleScope
	var processID, contextID uint32
	svcs := api.Services{Roles: fakeRoleService{
		list: func(_ context.Context, s model.RoleScope) ([]model.Role, error) {
			scope = s
			return []model.Role{
				{ID: 3, Label: "ssh"},
				{ID: 7, Label: "nginx:1.25"},
			}, nil
		},
		processes: func(_ context.Context, id uint32) (model.ProcessSet, error) {
			processID = id
			return model.ProcessSet{RootPID: 1234, PIDs: []uint32{1234, 1235}}, nil
		},
		contextIDs: func(_ context.Context, id uint32) ([]uint32, error) {
			contextID = id
			return []uint32{3, 4}, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "role", "show", "7")
	if err != nil {
		t.Fatalf("role show: %v", err)
	}
	if scope != model.RoleScopeAll {
		t.Errorf("scope = %v, want all", scope)
	}
	if processID != 7 || contextID != 7 {
		t.Errorf("queried ids = (%d, %d), want (7, 7)", processID, contextID)
	}
	want := "ID     7\nLABEL  nginx:1.25\n\nPROCESSES (root 1234)\n  1234\n  1235\n\n" +
		"CONTEXTS\n  3\n  4\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

func TestRoleShowByIDJSON(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		list: func(context.Context, model.RoleScope) ([]model.Role, error) {
			return []model.Role{{ID: 7, Label: "nginx:1.25"}}, nil
		},
		processes: func(context.Context, uint32) (model.ProcessSet, error) {
			return model.ProcessSet{RootPID: 1234, PIDs: []uint32{1234}}, nil
		},
		contextIDs: func(context.Context, uint32) ([]uint32, error) {
			return []uint32{3}, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "role", "show", "7", "-o", "json")
	if err != nil {
		t.Fatalf("role show json: %v", err)
	}
	want := "{\n  \"role_id\": 7,\n  \"role_label\": \"nginx:1.25\",\n  \"processes\": {\n" +
		"    \"root_pid\": 1234,\n    \"pids\": [\n      1234\n    ]\n  },\n" +
		"  \"context_ids\": [\n    3\n  ]\n}\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

func TestRoleShowByIDGetRolesFails(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		list: func(context.Context, model.RoleScope) ([]model.Role, error) {
			return nil, &api.StatusError{Op: "GetRoles", Kind: api.ErrorUnimplemented, Message: "nope"}
		},
		processes: func(context.Context, uint32) (model.ProcessSet, error) {
			return model.ProcessSet{RootPID: 0, PIDs: []uint32{1234}}, nil
		},
		contextIDs: func(context.Context, uint32) ([]uint32, error) {
			return []uint32{3}, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "role", "show", "7")
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(out, "LABEL") {
		t.Errorf("stdout contains LABEL on failed label segment:\n%s", out)
	}
	if !strings.Contains(out, "PROCESSES") || !strings.Contains(out, "CONTEXTS") {
		t.Errorf("stdout missing successful segments:\n%s", out)
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}
	if want := "label: GetRoles is not implemented by the server: nope"; err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}

	jsonOut, _, _ := executeWithServices(t, svcs, "role", "show", "7", "-o", "json")
	if !strings.Contains(jsonOut, "\"role_label\": null") {
		t.Errorf("json label not null:\n%s", jsonOut)
	}
}

func TestRoleShowByIDNotFound(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		list: func(context.Context, model.RoleScope) ([]model.Role, error) {
			return []model.Role{{ID: 3, Label: "ssh"}}, nil
		},
		processes: func(context.Context, uint32) (model.ProcessSet, error) {
			t.Fatal("processes must not be queried for a missing role")
			return model.ProcessSet{}, nil
		},
		contextIDs: func(context.Context, uint32) ([]uint32, error) {
			t.Fatal("contexts must not be queried for a missing role")
			return nil, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "role", "show", "7")
	if err == nil {
		t.Fatal("expected an error")
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}
	if want := "role 7 not found"; err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}

func TestRoleShowByLabel(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		list: func(context.Context, model.RoleScope) ([]model.Role, error) {
			return []model.Role{{ID: 7, Label: "nginx:1.25"}}, nil
		},
		processes: func(context.Context, uint32) (model.ProcessSet, error) {
			return model.ProcessSet{PIDs: []uint32{1234}}, nil
		},
		contextIDs: func(context.Context, uint32) ([]uint32, error) {
			return []uint32{}, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "role", "show", "nginx:1.25")
	if err != nil {
		t.Fatalf("role show: %v", err)
	}
	if !strings.Contains(out, "LABEL  nginx:1.25") {
		t.Errorf("stdout missing label:\n%s", out)
	}
}

func TestRoleShowNumericLabelRequiresFlag(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		list: func(context.Context, model.RoleScope) ([]model.Role, error) {
			return []model.Role{{ID: 5, Label: "12345"}}, nil
		},
		processes: func(context.Context, uint32) (model.ProcessSet, error) {
			return model.ProcessSet{PIDs: []uint32{}}, nil
		},
		contextIDs: func(context.Context, uint32) ([]uint32, error) {
			return []uint32{}, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "role", "show", "--label", "12345")
	if err != nil {
		t.Fatalf("role show --label: %v", err)
	}
	if !strings.Contains(out, "ID     5") {
		t.Errorf("stdout missing resolved id:\n%s", out)
	}

	// 不带 --label 时按 roleID 解析，节点上不存在 ID 12345。
	_, _, err = executeWithServices(t, svcs, "role", "show", "12345")
	if err == nil || err.Error() != "role 12345 not found" {
		t.Errorf("error = %v, want role 12345 not found", err)
	}
}

func TestRoleShowByLabelAmbiguous(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		list: func(context.Context, model.RoleScope) ([]model.Role, error) {
			return []model.Role{
				{ID: 3, Label: "dup"},
				{ID: 7, Label: "dup"},
			}, nil
		},
		processes: func(context.Context, uint32) (model.ProcessSet, error) {
			t.Fatal("processes must not be queried for an ambiguous label")
			return model.ProcessSet{}, nil
		},
		contextIDs: func(context.Context, uint32) ([]uint32, error) {
			t.Fatal("contexts must not be queried for an ambiguous label")
			return nil, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "role", "show", "dup")
	if err == nil {
		t.Fatal("expected an error")
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}
	if want := "role label \"dup\" matches multiple roles: 3, 7"; err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}

func TestRoleShowByLabelNotFound(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		list: func(context.Context, model.RoleScope) ([]model.Role, error) {
			return []model.Role{{ID: 3, Label: "ssh"}}, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "role", "show", "missing")
	if err == nil {
		t.Fatal("expected an error")
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if want := "role \"missing\" not found"; err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}

func TestRoleShowByLabelGetRolesFails(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		list: func(context.Context, model.RoleScope) ([]model.Role, error) {
			return nil, &api.StatusError{Op: "GetRoles", Kind: api.ErrorUnavailable, Message: "boom"}
		},
		processes: func(context.Context, uint32) (model.ProcessSet, error) {
			t.Fatal("processes must not be queried when target resolution fails")
			return model.ProcessSet{}, nil
		},
	}}
	_, _, err := executeWithServices(t, svcs, "role", "show", "nginx")
	if err == nil {
		t.Fatal("expected an error")
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}
	if !strings.Contains(err.Error(), "cannot connect to the CLI service") {
		t.Errorf("error = %q, want mapped Unavailable message", err.Error())
	}
}

func TestRoleShowInvalidTarget(t *testing.T) {
	for _, target := range []string{"0", "4294967296"} {
		t.Run(target, func(t *testing.T) {
			_, _, err := executeWithoutDial(t, "role", "show", target)
			if err == nil {
				t.Fatal("expected an error")
			}
			if ExitCode(err, false) != 2 {
				t.Errorf("ExitCode = %d, want 2", ExitCode(err, false))
			}
		})
	}
}

func TestRoleShowPartialSegments(t *testing.T) {
	svcs := api.Services{Roles: fakeRoleService{
		list: func(context.Context, model.RoleScope) ([]model.Role, error) {
			return []model.Role{{ID: 7, Label: "nginx"}}, nil
		},
		processes: func(context.Context, uint32) (model.ProcessSet, error) {
			return model.ProcessSet{}, &api.StatusError{
				Op: "GetProcessSet", Kind: api.ErrorUnimplemented, Message: "nope",
			}
		},
		contextIDs: func(context.Context, uint32) ([]uint32, error) {
			return []uint32{3}, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "role", "show", "7")
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(out, "PROCESSES") {
		t.Errorf("stdout contains failed PROCESSES section:\n%s", out)
	}
	if !strings.Contains(out, "CONTEXTS\n  3") {
		t.Errorf("stdout missing successful CONTEXTS section:\n%s", out)
	}
	if want := "processes: GetProcessSet is not implemented by the server: nope"; err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}

func TestContextShow(t *testing.T) {
	svcs := api.Services{Contexts: fakeContextService{
		processes: func(_ context.Context, id uint32) (model.ProcessSet, error) {
			if id != 3 {
				t.Errorf("context id = %d, want 3", id)
			}
			return model.ProcessSet{RootPID: 1234, PIDs: []uint32{1234, 1235}}, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "context", "show", "3")
	if err != nil {
		t.Fatalf("context show: %v", err)
	}
	want := "CONTEXT  3\n\nPROCESSES (root 1234)\n  1234\n  1235\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}

	jsonOut, _, err := executeWithServices(t, svcs, "context", "show", "3", "-o", "json")
	if err != nil {
		t.Fatalf("context show json: %v", err)
	}
	wantJSON := "{\n  \"context_id\": 3,\n  \"processes\": {\n    \"root_pid\": 1234,\n" +
		"    \"pids\": [\n      1234,\n      1235\n    ]\n  }\n}\n"
	if jsonOut != wantJSON {
		t.Errorf("json stdout = %q, want %q", jsonOut, wantJSON)
	}
}

func TestContextShowInvalidID(t *testing.T) {
	for _, id := range []string{"0", "abc", "4294967296"} {
		t.Run(id, func(t *testing.T) {
			_, _, err := executeWithoutDial(t, "context", "show", id)
			if err == nil {
				t.Fatal("expected an error")
			}
			if ExitCode(err, false) != 2 {
				t.Errorf("ExitCode = %d, want 2", ExitCode(err, false))
			}
		})
	}
}

func TestContextShowError(t *testing.T) {
	svcs := api.Services{Contexts: fakeContextService{
		processes: func(context.Context, uint32) (model.ProcessSet, error) {
			return model.ProcessSet{}, &api.StatusError{
				Op: "GetProcessSet", Kind: api.ErrorInvalidArgument, Message: "bad context",
			}
		},
	}}
	out, _, err := executeWithServices(t, svcs, "context", "show", "3")
	if err == nil {
		t.Fatal("expected an error")
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}
	if err.Error() != "bad context" {
		t.Errorf("error = %q, want server message", err.Error())
	}
}

func TestStatus(t *testing.T) {
	var scope model.RoleScope
	svcs := api.Services{
		Roles: fakeRoleService{
			list: func(_ context.Context, s model.RoleScope) ([]model.Role, error) {
				scope = s
				return []model.Role{{ID: 7}, {ID: 8}}, nil
			},
			stats: func(context.Context) (model.RoleStats, error) {
				return model.RoleStats{Rejected: uint64Ptr(1)}, nil
			},
		},
		Contexts: fakeContextService{
			exceptionIDs: func(context.Context) ([]uint32, error) { return []uint32{3}, nil },
			extraIDs:     func(context.Context) ([]uint32, error) { return []uint32{4, 5}, nil },
			stats: func(context.Context) (model.ContextStats, error) {
				return model.ContextStats{UnknownUnregister: uint64Ptr(2)}, nil
			},
		},
		Process: fakeProcessService{
			stats: func(context.Context) (model.ProcessStats, error) {
				return model.ProcessStats{PidReused: uint64Ptr(1)}, nil
			},
		},
		Events: fakeEventService{
			stats: func(context.Context) (model.PipelineStats, error) {
				return model.PipelineStats{
					Collector: []model.CollectorLineStats{{
						Line: "syscall", Consumed: 5, ChannelDropped: 1,
						SkippedProbes: 7, AttachFailed: 8, PendingLost: 9,
						Malformed: 10, Attached: true,
					}},
					Drops: []model.LineDropStats{{
						Line: "syscall", CollectorDropped: 1, SemanticDropped: 2,
					}},
					Semantic: &model.SemanticStats{ProcessedSyscall: 4, PathUnresolved: 2},
					Engine:   &model.EngineStats{PeakCLIStreams: 2},
					CLI:      &model.CLIStreamStats{Active: 1, Peak: 2, Dropped: 3},
				}, nil
			},
		},
	}
	out, _, err := executeWithServices(t, svcs, "status")
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if scope != model.RoleScopeSupervision {
		t.Errorf("scope = %v, want supervision", scope)
	}
	for _, line := range []string{
		"SUPERVISED ROLES", "2", "EXCEPTION CONTEXTS", "1", "EXTRA CONTEXTS",
		"ROLE STATS", "CONTEXT STATS", "unknown_unregister",
		"PROCESS STATS", "pid_reused", "RUNTIME STATS", "syscall",
		"SKIPPED", "ATTACH_FAIL", "PENDING_LOST", "MALFORMED", "DROPS",
		"COLLECTOR→SEMANTIC", "SEMANTIC→ENGINE", "SEMANTIC",
		"path_unresolved",
		"ENGINE",
		"CLI STREAMS",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("stdout missing %q:\n%s", line, out)
		}
	}

	jsonOut, _, err := executeWithServices(t, svcs, "status", "-o", "json")
	if err != nil {
		t.Fatalf("status json: %v", err)
	}
	for _, field := range []string{
		"\"supervised_role_count\": 2",
		"\"exception_context_count\": 1",
		"\"extra_context_count\": 2",
		"\"role_stats\"",
		"\"context_stats\"",
		"\"process_stats\"",
		"\"runtime_stats\"",
		"\"malformed\": 10",
		"\"path_unresolved\": 2",
	} {
		if !strings.Contains(jsonOut, field) {
			t.Errorf("json missing %q:\n%s", field, jsonOut)
		}
	}
}

func TestStatusPartial(t *testing.T) {
	svcs := api.Services{
		Roles: fakeRoleService{
			list: func(context.Context, model.RoleScope) ([]model.Role, error) {
				return nil, &api.StatusError{Op: "GetRoles", Kind: api.ErrorUnimplemented, Message: "nope"}
			},
			stats: func(context.Context) (model.RoleStats, error) {
				return model.RoleStats{}, nil
			},
		},
		Contexts: fakeContextService{
			exceptionIDs: func(context.Context) ([]uint32, error) { return []uint32{3}, nil },
			extraIDs:     func(context.Context) ([]uint32, error) { return []uint32{4}, nil },
			stats: func(context.Context) (model.ContextStats, error) {
				return model.ContextStats{}, nil
			},
		},
		Process: fakeProcessService{
			stats: func(context.Context) (model.ProcessStats, error) {
				return model.ProcessStats{}, nil
			},
		},
	}
	out, _, err := executeWithServices(t, svcs, "status")
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(out, "SUPERVISED ROLES") {
		t.Errorf("stdout contains failed supervised roles segment:\n%s", out)
	}
	if !strings.Contains(out, "EXCEPTION CONTEXTS") || !strings.Contains(out, "ROLE STATS") ||
		!strings.Contains(out, "PROCESS STATS") {
		t.Errorf("stdout missing successful segments:\n%s", out)
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}
	if want := "supervised roles: GetRoles is not implemented by the server: nope"; err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}

	jsonOut, _, _ := executeWithServices(t, svcs, "status", "-o", "json")
	if !strings.Contains(jsonOut, "\"supervised_role_count\": null") {
		t.Errorf("json count not null:\n%s", jsonOut)
	}
}

func TestStatusAllFail(t *testing.T) {
	failRoles := func(context.Context) (model.RoleStats, error) {
		return model.RoleStats{}, &api.StatusError{Op: "GetStats", Kind: api.ErrorUnavailable, Message: "boom"}
	}
	failContexts := func(context.Context) (model.ContextStats, error) {
		return model.ContextStats{}, &api.StatusError{Op: "GetStats", Kind: api.ErrorUnavailable, Message: "boom"}
	}
	failIDs := func(context.Context) ([]uint32, error) {
		return nil, &api.StatusError{Op: "Get", Kind: api.ErrorUnavailable, Message: "boom"}
	}
	svcs := api.Services{
		Roles: fakeRoleService{
			list: func(context.Context, model.RoleScope) ([]model.Role, error) {
				return nil, &api.StatusError{Op: "GetRoles", Kind: api.ErrorUnavailable, Message: "boom"}
			},
			stats: failRoles,
		},
		Contexts: fakeContextService{
			exceptionIDs: failIDs,
			extraIDs:     failIDs,
			stats:        failContexts,
		},
		Process: fakeProcessService{
			stats: func(context.Context) (model.ProcessStats, error) {
				return model.ProcessStats{}, &api.StatusError{Op: "GetStats", Kind: api.ErrorUnavailable, Message: "boom"}
			},
		},
	}
	out, _, err := executeWithServices(t, svcs, "status")
	if err == nil {
		t.Fatal("expected an error")
	}
	if out != "" {
		t.Errorf("table stdout = %q, want empty", out)
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}

	jsonOut, _, _ := executeWithServices(t, svcs, "status", "-o", "json")
	for _, field := range []string{
		"\"supervised_role_count\": null",
		"\"exception_context_count\": null",
		"\"extra_context_count\": null",
		"\"role_stats\": null",
		"\"context_stats\": null",
		"\"process_stats\": null",
	} {
		if !strings.Contains(jsonOut, field) {
			t.Errorf("json missing %q:\n%s", field, jsonOut)
		}
	}
}

func testEventStream() *fakeEventStream {
	return &fakeEventStream{items: []model.StreamItem{
		{Event: &model.Event{
			Head: model.Head{
				RoleLabel: "nginx:1.25",
				RoleID:    7,
				ContextID: 3,
				PID:       1234,
				PPID:      1,
				Type:      model.EventTypeSyscall,
				Subtype:   model.SubtypeExec,
			},
			Payload: model.Payload{Kind: model.SubtypeExec, Fields: map[string]any{
				"syscall_name": "execve", "semantic_filename": "/usr/sbin/nginx",
			}},
		}},
		{Stats: &model.StreamStats{DroppedEvents: 2}},
		{Event: &model.Event{
			Head: model.Head{
				RoleID:  7,
				PID:     2002,
				PPID:    1,
				Type:    model.EventTypeSyscall,
				Subtype: model.SubtypeFile,
			},
			Payload: model.Payload{Kind: model.SubtypeFile, Fields: map[string]any{
				"syscall_name": "openat", "path1": "/etc/nginx/nginx.conf",
			}},
		}},
	}}
}

func TestEventsTable(t *testing.T) {
	stream := testEventStream()
	svcs := api.Services{Events: fakeEventService{
		subscribe: func(context.Context, model.RuntimeSelector,
			[]model.Subtype) (api.EventStream, error) {
			return stream, nil
		},
	}}
	out, errOut, err := executeWithServices(t, svcs, "events")
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	for _, want := range []string{
		"TYPE", "SUBTYPE", "UID", "EUID", "PID", "PPID", "ROLE", "CTX", "DETAIL",
		"syscall", "exec", "execve /usr/sbin/nginx",
		"file", "openat path=/etc/nginx/nginx.conf",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(errOut, "dropped events: 2\n") {
		t.Errorf("stderr missing dropped line: %q", errOut)
	}
	if !strings.Contains(errOut, "events: 2 received, 2 dropped\n") {
		t.Errorf("stderr missing summary: %q", errOut)
	}
	if !stream.closed {
		t.Error("stream was not closed")
	}

	noHeadersStream := testEventStream()
	noHeadersSvcs := api.Services{Events: fakeEventService{
		subscribe: func(context.Context, model.RuntimeSelector,
			[]model.Subtype) (api.EventStream, error) {
			return noHeadersStream, nil
		},
	}}
	out, _, err = executeWithServices(t, noHeadersSvcs, "events", "--no-headers")
	if err != nil {
		t.Fatalf("events --no-headers: %v", err)
	}
	if strings.Contains(out, "DETAIL") {
		t.Errorf("stdout contains header with --no-headers:\n%s", out)
	}
}

func TestEventsJSON(t *testing.T) {
	stream := &fakeEventStream{items: []model.StreamItem{
		{Event: &model.Event{
			Head: model.Head{
				RoleLabel: "nginx",
				RoleID:    7,
				PID:       1234,
				PPID:      1,
				Type:      model.EventTypeSyscall,
				Subtype:   model.SubtypeFile,
				TaskKind:  model.TaskKindUser,
			},
			Payload: model.Payload{Kind: model.SubtypeFile, Fields: map[string]any{
				"syscall_name": "openat", "path1": "/x",
			}},
		}},
		{Stats: &model.StreamStats{DroppedEvents: 2}},
	}}
	svcs := api.Services{Events: fakeEventService{
		subscribe: func(context.Context, model.RuntimeSelector,
			[]model.Subtype) (api.EventStream, error) {
			return stream, nil
		},
	}}
	out, errOut, err := executeWithServices(t, svcs, "events", "-o", "json")
	if err != nil {
		t.Fatalf("events json: %v", err)
	}
	want := `{"kind":"event","head":{"role_label":"nginx","role_id":7,` +
		`"context_id":0,"pid":1234,"pid_start_time":0,"ppid":1,` +
		`"ppid_start_time":0,"type":"syscall","subtype":"file",` +
		`"ts_ns":0,"tid":0,"task_kind":"user","corr":null,"origin":null,` +
		`"uid":0,"euid":0,"ret":0,"comm":"","mnt_ns":0,"exe":""},` +
		`"payload":{"kind":"file","fields":{"path1":"/x",` +
		`"syscall_name":"openat"}}}` + "\n" +
		`{"kind":"stats","dropped_events":2}` + "\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
}

func TestEventsFilters(t *testing.T) {
	var gotSelector model.RuntimeSelector
	var gotSubtypes []model.Subtype
	svcs := api.Services{Events: fakeEventService{
		subscribe: func(_ context.Context, sel model.RuntimeSelector,
			subtypes []model.Subtype) (api.EventStream, error) {
			gotSelector = sel
			gotSubtypes = subtypes
			return &fakeEventStream{}, nil
		},
	}}
	_, _, err := executeWithServices(t, svcs, "events",
		"-t", "file,credential", "-i", "role=nginx", "-i", "pid=1234", "-i", "roleID=7")
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	wantSubtypes := []model.Subtype{model.SubtypeCredential, model.SubtypeFile}
	if !reflect.DeepEqual(gotSubtypes, wantSubtypes) {
		t.Errorf("subtypes = %v, want %v", gotSubtypes, wantSubtypes)
	}
	wantSelector := model.RuntimeSelector{
		RoleIDs:    []uint32{7},
		RoleLabels: []string{"nginx"},
		PIDs:       []uint32{1234},
	}
	if !reflect.DeepEqual(gotSelector, wantSelector) {
		t.Errorf("selector = %+v, want %+v", gotSelector, wantSelector)
	}
}

func TestEventsExprPassedToSubscribe(t *testing.T) {
	var gotOpts api.SubscribeOptions
	svcs := api.Services{Events: fakeEventService{
		gotOpts: &gotOpts,
		subscribe: func(context.Context, model.RuntimeSelector,
			[]model.Subtype) (api.EventStream, error) {
			return &fakeEventStream{}, nil
		},
	}}
	_, _, err := executeWithServices(t, svcs, "events",
		"-e", "subtype=exec or pid=7", "-e", "not role=systemd")
	if err != nil {
		t.Fatalf("events -e: %v", err)
	}
	want := &model.FilterExpr{Logic: model.FilterLogicAnd, Kids: []model.FilterExpr{
		{Logic: model.FilterLogicOr, Kids: []model.FilterExpr{
			{Atom: &model.FilterAtom{
				Field: model.FilterFieldSubtype, Compare: model.FilterCompareEq,
				Subtypes: []model.Subtype{model.SubtypeExec},
			}},
			{Atom: &model.FilterAtom{
				Field: model.FilterFieldPID, Compare: model.FilterCompareEq,
				Numbers: []uint32{7},
			}},
		}},
		{Logic: model.FilterLogicNot, Kids: []model.FilterExpr{
			{Atom: &model.FilterAtom{
				Field: model.FilterFieldRoleLabel, Compare: model.FilterCompareEq,
				Strings: []string{"systemd"},
			}},
		}},
	}}
	if !reflect.DeepEqual(gotOpts.Expr, want) {
		t.Errorf("Expr = %#v, want %#v", gotOpts.Expr, want)
	}
	if gotOpts.BatchSize != 64 {
		t.Errorf("BatchSize = %d, want 64", gotOpts.BatchSize)
	}
}

func TestEventsInvalidExpr(t *testing.T) {
	_, _, err := executeWithoutDial(t, "events", "-e", "pid=1 and")
	if err == nil {
		t.Fatal("expected an error")
	}
	if ExitCode(err, false) != 2 {
		t.Errorf("ExitCode = %d, want 2", ExitCode(err, false))
	}
	want := `invalid -e value "pid=1 and": expected a predicate at column 10`
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
	if count := strings.Count(err.Error(), "invalid -e value"); count != 1 {
		t.Errorf("invalid -e value appears %d times", count)
	}
}

func TestEventsOldKindKeyRejected(t *testing.T) {
	_, _, err := executeWithoutDial(t, "events", "-e", "kind=exec")
	if err == nil {
		t.Fatal("expected an error")
	}
	if ExitCode(err, false) != 2 {
		t.Errorf("ExitCode = %d, want 2", ExitCode(err, false))
	}
	if !strings.Contains(err.Error(), `unknown key "kind"`) {
		t.Errorf("error = %q, want an unknown key error", err.Error())
	}
}

func TestEventsSubtypeExprConflict(t *testing.T) {
	for _, args := range [][]string{
		{"events", "-t", "file", "-e", "subtype=exec"},
		{"events", "--type", "process", "-e", "not (subtype=file)"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			_, _, err := executeWithoutDial(t, args...)
			if err == nil {
				t.Fatal("expected an error")
			}
			if ExitCode(err, false) != 2 {
				t.Errorf("ExitCode = %d, want 2", ExitCode(err, false))
			}
			want := "--type and a subtype predicate in --expr cannot be combined"
			if err.Error() != want {
				t.Errorf("error = %q, want %q", err.Error(), want)
			}
		})
	}

	svcs := api.Services{Events: fakeEventService{
		subscribe: func(context.Context, model.RuntimeSelector,
			[]model.Subtype) (api.EventStream, error) {
			return &fakeEventStream{}, nil
		},
	}}
	if _, _, err := executeWithServices(t, svcs, "events",
		"-t", "file", "-e", "type=syscall"); err != nil {
		t.Errorf("events -t with a type expression: %v", err)
	}
	if _, _, err := executeWithServices(t, svcs, "events",
		"-e", "type=syscall"); err != nil {
		t.Errorf("events -e type without -t: %v", err)
	}
}

func TestEventsSelectorAllowsZeroIDs(t *testing.T) {
	var gotSelector model.RuntimeSelector
	svcs := api.Services{Events: fakeEventService{
		subscribe: func(_ context.Context, sel model.RuntimeSelector,
			_ []model.Subtype) (api.EventStream, error) {
			gotSelector = sel
			return &fakeEventStream{}, nil
		},
	}}
	if _, _, err := executeWithServices(t, svcs, "events",
		"-i", "contextID=0", "-i", "roleID=0"); err != nil {
		t.Fatalf("events -i 0: %v", err)
	}
	want := model.RuntimeSelector{
		RoleIDs:    []uint32{0},
		ContextIDs: []uint32{0},
	}
	if !reflect.DeepEqual(gotSelector, want) {
		t.Errorf("selector = %+v, want %+v", gotSelector, want)
	}
}

func TestEventsUsageErrors(t *testing.T) {
	tests := [][]string{
		{"events", "--timeout", "1s"},
		{"events", "--duration=-1s"},
		{"events", "-t", "bogus"},
		{"events", "-i", "pid=0"},
		{"events", "-i", "bogus=1"},
		{"events", "-e", "pid=1 and"},
		{"events", "-e", "pid=0"},
		{"events", "-t", "file", "-e", "subtype=exec"},
		{"events", "-e", "type=file"},
		{"events", "--tee"},
		{"events", "-w", ""},
	}
	for _, args := range tests {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			_, _, err := executeWithoutDial(t, args...)
			if err == nil {
				t.Fatal("expected an error")
			}
			if ExitCode(err, false) != 2 {
				t.Errorf("ExitCode = %d, want 2", ExitCode(err, false))
			}
		})
	}
}

type blockingStream struct {
	ctx context.Context
}

func (s blockingStream) Recv() (model.StreamItem, error) {
	<-s.ctx.Done()
	return model.StreamItem{}, &api.StatusError{
		Op: "ReceiveEvent", Kind: api.ErrorCanceled,
	}
}

func (blockingStream) Close() error { return nil }

func TestEventsDuration(t *testing.T) {
	svcs := api.Services{Events: fakeEventService{
		subscribe: func(ctx context.Context, _ model.RuntimeSelector,
			_ []model.Subtype) (api.EventStream, error) {
			return blockingStream{ctx: ctx}, nil
		},
	}}
	out, errOut, err := executeWithServices(t, svcs, "events", "--duration", "20ms")
	if err != nil {
		t.Fatalf("events --duration: %v", err)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if errOut != "events: 0 received, 0 dropped\n" {
		t.Errorf("stderr = %q, want summary", errOut)
	}
	if code := ExitCode(err, false); code != 0 {
		t.Errorf("ExitCode = %d, want 0", code)
	}
}

func TestEventsDeadlineWithoutContextError(t *testing.T) {
	for _, kind := range []api.ErrorKind{api.ErrorDeadlineExceeded, api.ErrorCanceled} {
		t.Run(fmt.Sprint(kind), func(t *testing.T) {
			svcs := api.Services{Events: fakeEventService{
				subscribe: func(context.Context, model.RuntimeSelector,
					[]model.Subtype) (api.EventStream, error) {
					return &fakeEventStream{endErr: &api.StatusError{
						Op: "ReceiveEvent", Kind: kind, Message: "stop",
					}}, nil
				},
			}}
			_, errOut, err := executeWithServices(t, svcs, "events", "--duration", "1s")
			if err != nil {
				t.Fatalf("events: %v (want normal termination)", err)
			}
			if !strings.Contains(errOut, "events: 0 received, 0 dropped\n") {
				t.Errorf("stderr missing summary: %q", errOut)
			}
		})
	}
}

func TestEventsRPCError(t *testing.T) {
	svcs := api.Services{Events: fakeEventService{
		subscribe: func(context.Context, model.RuntimeSelector,
			[]model.Subtype) (api.EventStream, error) {
			return &fakeEventStream{endErr: &api.StatusError{
				Op: "ReceiveEvent", Kind: api.ErrorUnimplemented, Message: "nope",
			}}, nil
		},
	}}
	_, errOut, err := executeWithServices(t, svcs, "events")
	if err == nil {
		t.Fatal("expected an error")
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}
	if want := "ReceiveEvent is not implemented by the server: nope"; err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
	if !strings.Contains(errOut, "events: 0 received, 0 dropped\n") {
		t.Errorf("stderr missing summary: %q", errOut)
	}
}

type epipeWriter struct{}

func (epipeWriter) Write([]byte) (int, error) { return 0, syscall.EPIPE }

func TestEventsEPIPE(t *testing.T) {
	for _, format := range []render.Format{render.FormatTable, render.FormatJSON} {
		svcs := api.Services{Events: fakeEventService{
			subscribe: func(context.Context, model.RuntimeSelector,
				[]model.Subtype) (api.EventStream, error) {
				return testEventStream(), nil
			},
		}}
		r := render.New(format, render.Options{})
		err := runEvents(context.Background(), eventsRun{
			Out:      epipeWriter{},
			ErrOut:   io.Discard,
			Renderer: r,
			Format:   format,
			Service:  svcs.Events,
		})
		if err != nil {
			t.Errorf("format %v: runEvents = %v, want nil", format, err)
		}
	}
}

func eventsServices(stream api.EventStream) api.Services {
	return api.Services{Events: fakeEventService{
		subscribe: func(context.Context, model.RuntimeSelector,
			[]model.Subtype) (api.EventStream, error) {
			return stream, nil
		},
	}}
}

func TestEventsWriteFileJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	out, errOut, err := executeWithServices(t, eventsServices(testEventStream()),
		"events", "-o", "json", "-w", path)
	if err != nil {
		t.Fatalf("events -w: %v", err)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("read events file: %v", readErr)
	}
	for _, want := range []string{`"kind":"event"`, `"kind":"stats"`, `"dropped_events":2`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("file missing %q:\n%s", want, data)
		}
	}
}

func TestEventsWriteFileTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.txt")
	stream := testEventStream()
	out, errOut, err := executeWithServices(t, eventsServices(stream), "events", "-w", path)
	if err != nil {
		t.Fatalf("events -w: %v", err)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("read events file: %v", readErr)
	}
	for _, want := range []string{
		"TYPE", "PID", "DETAIL", "syscall", "execve /usr/sbin/nginx",
		"file", "/etc/nginx/nginx.conf",
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("file missing %q:\n%s", want, data)
		}
	}
	if !strings.Contains(errOut, "dropped events: 2\n") {
		t.Errorf("stderr missing dropped line: %q", errOut)
	}
	if !strings.Contains(errOut, "events: 2 received, 2 dropped\n") {
		t.Errorf("stderr missing summary: %q", errOut)
	}
	if !stream.closed {
		t.Error("stream was not closed")
	}
}

func TestEventsWriteFileNoHeaders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.txt")
	out, _, err := executeWithServices(t, eventsServices(testEventStream()),
		"events", "-w", path, "--no-headers")
	if err != nil {
		t.Fatalf("events -w --no-headers: %v", err)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("read events file: %v", readErr)
	}
	got := string(data)
	if strings.Contains(got, "DETAIL") || strings.Contains(got, "TYPE") {
		t.Errorf("file contains table header with --no-headers:\n%s", got)
	}
	if !strings.Contains(got, "syscall") {
		t.Errorf("file missing event row:\n%s", got)
	}
}

func TestEventsWriteFileTeeJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	out, errOut, err := executeWithServices(t, eventsServices(testEventStream()),
		"events", "-o", "json", "-w", path, "--tee")
	if err != nil {
		t.Fatalf("events -w --tee: %v", err)
	}
	if out == "" {
		t.Fatal("stdout is empty with --tee")
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("read events file: %v", readErr)
	}
	if out != string(data) {
		t.Errorf("stdout and file differ:\nstdout:\n%s\nfile:\n%s", out, data)
	}
}

func TestEventsWriteFileTruncates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	if err := os.WriteFile(path, []byte("old content"), 0o600); err != nil {
		t.Fatalf("seed file: %v", err)
	}
	if _, _, err := executeWithServices(t, eventsServices(testEventStream()),
		"events", "-o", "json", "-w", path); err != nil {
		t.Fatalf("events -w: %v", err)
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("read events file: %v", readErr)
	}
	if strings.Contains(string(data), "old content") {
		t.Errorf("file was not truncated:\n%s", data)
	}
	if !strings.Contains(string(data), `"kind":"event"`) {
		t.Errorf("file missing event data:\n%s", data)
	}
}

func TestEventsWriteFilePrivatePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	if _, _, err := executeWithServices(t, eventsServices(testEventStream()),
		"events", "-o", "json", "-w", path); err != nil {
		t.Fatalf("events -w: %v", err)
	}
	info, statErr := os.Stat(path)
	if statErr != nil {
		t.Fatalf("stat events file: %v", statErr)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Errorf("perm = %o, want no group/other permission bits", perm)
	}
}

func TestEventsWriteFileOpenError(t *testing.T) {
	svcs := api.Services{Events: fakeEventService{
		subscribe: func(context.Context, model.RuntimeSelector,
			[]model.Subtype) (api.EventStream, error) {
			t.Fatal("subscribe must not be called when the events file cannot be opened")
			return nil, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "events", "-w", t.TempDir())
	if err == nil {
		t.Fatal("expected an error")
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}
	if !strings.Contains(err.Error(), "open events file") {
		t.Errorf("error = %q, want open events file message", err.Error())
	}
}

func TestWriteFlagOnlyForEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	_, _, err := executeWithoutDial(t, "role", "list", "-w", path)
	if err == nil {
		t.Fatal("expected an error")
	}
	if ExitCode(err, false) != 2 {
		t.Errorf("ExitCode = %d, want 2", ExitCode(err, false))
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Errorf("file was created by a non-events command: %v", statErr)
	}
}

func TestEventsWriteFileSubscribeFailureLeavesEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	if err := os.WriteFile(path, []byte("old content"), 0o600); err != nil {
		t.Fatalf("seed file: %v", err)
	}
	svcs := api.Services{Events: fakeEventService{
		subscribe: func(context.Context, model.RuntimeSelector,
			[]model.Subtype) (api.EventStream, error) {
			return nil, &api.StatusError{
				Op: "ReceiveEvent", Kind: api.ErrorUnimplemented, Message: "nope",
			}
		},
	}}
	_, _, err := executeWithServices(t, svcs, "events", "-w", path)
	if err == nil {
		t.Fatal("expected an error")
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}
	info, statErr := os.Stat(path)
	if statErr != nil {
		t.Fatalf("stat events file: %v", statErr)
	}
	if info.Size() != 0 {
		t.Errorf("file size = %d, want 0 (created and truncated before subscribe)", info.Size())
	}
}

func TestEventsWriteFileDialFailureKeepsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	const old = "old content\n"
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatalf("seed file: %v", err)
	}
	_, _, err := executeWithDial(t, func(context.Context, string) (api.Services, io.Closer, error) {
		return api.Services{}, nil, &api.StatusError{
			Op: "Dial", Kind: api.ErrorUnavailable, Message: "boom",
		}
	}, "events", "-w", path)
	if err == nil {
		t.Fatal("expected an error")
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("read events file: %v", readErr)
	}
	if string(data) != old {
		t.Errorf("file = %q, want untouched %q", data, old)
	}
}

func TestEventsWriteFileDuration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.txt")
	svcs := api.Services{Events: fakeEventService{
		subscribe: func(ctx context.Context, _ model.RuntimeSelector,
			_ []model.Subtype) (api.EventStream, error) {
			return blockingStream{ctx: ctx}, nil
		},
	}}
	out, errOut, err := executeWithServices(t, svcs, "events", "--duration", "20ms", "-w", path)
	if err != nil {
		t.Fatalf("events --duration -w: %v", err)
	}
	if code := ExitCode(err, false); code != 0 {
		t.Errorf("ExitCode = %d, want 0", code)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if errOut != "events: 0 received, 0 dropped\n" {
		t.Errorf("stderr = %q, want summary", errOut)
	}
	info, statErr := os.Stat(path)
	if statErr != nil {
		t.Fatalf("stat events file: %v", statErr)
	}
	if info.Size() != 0 {
		t.Errorf("file size = %d, want 0", info.Size())
	}
}

func TestRunEventsTeeStdoutEPIPE(t *testing.T) {
	var file bytes.Buffer
	err := runEvents(context.Background(), eventsRun{
		Out:      epipeWriter{},
		ErrOut:   io.Discard,
		Renderer: render.New(render.FormatJSON, render.Options{}),
		Format:   render.FormatJSON,
		Service:  eventsServices(testEventStream()).Events,
		File:     &file,
	})
	if err != nil {
		t.Fatalf("runEvents = %v, want nil", err)
	}
	got := file.String()
	for _, want := range []string{`"kind":"event"`, `"kind":"stats"`, `"dropped_events":2`} {
		if !strings.Contains(got, want) {
			t.Errorf("file missing %q:\n%s", want, got)
		}
	}
}

func TestEventsWriteFileWriteError(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("/dev/full is not available")
	}
	_, _, err := executeWithServices(t, eventsServices(testEventStream()),
		"events", "-o", "json", "-w", "/dev/full")
	if err == nil {
		t.Fatal("expected an error")
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}
	if !strings.Contains(err.Error(), "no space left on device") {
		t.Errorf("error = %q, want a write failure", err.Error())
	}
}

func TestRestoreSignals(t *testing.T) {
	app := NewApp(nil)
	called := false
	app.SetSignalStop(func() { called = true })
	app.restoreSignals()
	if !called {
		t.Error("signal stop was not called")
	}
}

func TestGroupRejectsUnknownSubcommand(t *testing.T) {
	for _, group := range []string{"role", "context"} {
		t.Run(group, func(t *testing.T) {
			_, _, err := executeWithoutDial(t, group, "bogus")
			if err == nil {
				t.Fatal("expected an error")
			}
			if ExitCode(err, false) != 2 {
				t.Errorf("ExitCode = %d, want 2", ExitCode(err, false))
			}
		})
	}
}

func TestGroupWithoutSubcommandPrintsHelp(t *testing.T) {
	for _, group := range []string{"role", "context"} {
		t.Run(group, func(t *testing.T) {
			out, _, err := executeWithoutDial(t, group)
			if err != nil {
				t.Fatalf("%s: %v", group, err)
			}
			if !strings.Contains(out, "Available Commands:") {
				t.Errorf("%s output does not look like help:\n%s", group, out)
			}
		})
	}
}

func TestInvalidPID(t *testing.T) {
	for _, pid := range []string{"0", "abc", "4294967296"} {
		t.Run(pid, func(t *testing.T) {
			_, _, err := executeWithoutDial(t, "role", "which", pid)
			if err == nil {
				t.Fatal("expected an error")
			}
			if ExitCode(err, false) != 2 {
				t.Errorf("ExitCode = %d, want 2", ExitCode(err, false))
			}
		})
	}
}

func TestContextListDefault(t *testing.T) {
	callExtra := false
	svcs := api.Services{Contexts: fakeContextService{
		exceptionIDs: func(context.Context) ([]uint32, error) { return []uint32{3}, nil },
		extraIDs: func(context.Context) ([]uint32, error) {
			callExtra = true
			return nil, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "context", "list")
	if err != nil {
		t.Fatalf("context list: %v", err)
	}
	if callExtra {
		t.Error("extra contexts queried without -k extra")
	}
	want := "KIND   CONTEXT_ID\nexcep  3\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

func TestContextListKinds(t *testing.T) {
	svcs := api.Services{Contexts: fakeContextService{
		exceptionIDs: func(context.Context) ([]uint32, error) { return []uint32{3}, nil },
		extraIDs:     func(context.Context) ([]uint32, error) { return []uint32{4}, nil },
	}}
	out, _, err := executeWithServices(t, svcs, "context", "list", "-k", "excep,extra")
	if err != nil {
		t.Fatalf("context list: %v", err)
	}
	want := "KIND   CONTEXT_ID\nexcep  3\nextra  4\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}

	out, _, err = executeWithServices(t, svcs, "context", "list", "-k", "all", "-o", "json")
	if err != nil {
		t.Fatalf("context list json: %v", err)
	}
	wantJSON := "[\n  {\n    \"kind\": \"excep\",\n    \"context_id\": 3\n  },\n" +
		"  {\n    \"kind\": \"extra\",\n    \"context_id\": 4\n  }\n]\n"
	if out != wantJSON {
		t.Errorf("json stdout = %q, want %q", out, wantJSON)
	}
}

func TestContextListKindExtraOnly(t *testing.T) {
	callExcep := false
	svcs := api.Services{Contexts: fakeContextService{
		exceptionIDs: func(context.Context) ([]uint32, error) {
			callExcep = true
			return nil, nil
		},
		extraIDs: func(context.Context) ([]uint32, error) { return []uint32{4}, nil },
	}}
	out, _, err := executeWithServices(t, svcs, "context", "list", "-k", "extra")
	if err != nil {
		t.Fatalf("context list: %v", err)
	}
	if callExcep {
		t.Error("exception contexts queried with -k extra")
	}
	if want := "KIND   CONTEXT_ID\nextra  4\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

func TestContextListRepeatedKindFlags(t *testing.T) {
	svcs := api.Services{Contexts: fakeContextService{
		exceptionIDs: func(context.Context) ([]uint32, error) { return []uint32{3}, nil },
		extraIDs:     func(context.Context) ([]uint32, error) { return []uint32{4}, nil },
	}}
	out, _, err := executeWithServices(t, svcs, "context", "list", "-k", "extra", "-k", "excep")
	if err != nil {
		t.Fatalf("context list: %v", err)
	}
	if want := "KIND   CONTEXT_ID\nexcep  3\nextra  4\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

func TestContextListAllFail(t *testing.T) {
	failing := func(context.Context) ([]uint32, error) {
		return nil, &api.StatusError{Op: "Get", Kind: api.ErrorUnavailable, Message: "boom"}
	}
	svcs := api.Services{Contexts: fakeContextService{
		exceptionIDs: failing,
		extraIDs:     failing,
	}}
	out, errOut, err := executeWithServices(t, svcs, "context", "list", "-k", "all")
	if err == nil {
		t.Fatal("expected an error")
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}
	if !strings.Contains(err.Error(), "excep contexts:") ||
		!strings.Contains(err.Error(), "extra contexts:") {
		t.Errorf("error = %q, want both failed segments", err.Error())
	}
}

func TestContextListInvalidKind(t *testing.T) {
	_, _, err := executeWithoutDial(t, "context", "list", "-k", "bogus")
	if err == nil {
		t.Fatal("expected an error")
	}
	if ExitCode(err, false) != 2 {
		t.Errorf("ExitCode = %d, want 2", ExitCode(err, false))
	}
}

func TestContextListPartialFailure(t *testing.T) {
	svcs := api.Services{Contexts: fakeContextService{
		exceptionIDs: func(context.Context) ([]uint32, error) {
			return nil, &api.StatusError{
				Op: "GetExcepCtx", Kind: api.ErrorUnimplemented, Message: "nope",
			}
		},
		extraIDs: func(context.Context) ([]uint32, error) { return []uint32{4}, nil },
	}}
	out, errOut, err := executeWithServices(t, svcs, "context", "list", "-k", "all")
	if err == nil {
		t.Fatal("expected an error")
	}
	if want := "KIND   CONTEXT_ID\nextra  4\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty (hint suppressed on failure)", errOut)
	}
	if ExitCode(err, false) != 1 {
		t.Errorf("ExitCode = %d, want 1", ExitCode(err, false))
	}
	want := "excep contexts: GetExcepCtx is not implemented by the server: nope"
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}

func TestContextListEmpty(t *testing.T) {
	svcs := api.Services{Contexts: fakeContextService{
		exceptionIDs: func(context.Context) ([]uint32, error) { return []uint32{}, nil },
	}}
	out, errOut, err := executeWithServices(t, svcs, "context", "list")
	if err != nil {
		t.Fatalf("context list: %v", err)
	}
	if out != "KIND  CONTEXT_ID\n" {
		t.Errorf("stdout = %q, want header only", out)
	}
	if errOut != "no matching entries\n" {
		t.Errorf("stderr = %q, want hint", errOut)
	}
}

func TestProcessStats(t *testing.T) {
	svcs := api.Services{Process: fakeProcessService{
		stats: func(context.Context) (model.ProcessStats, error) {
			return model.ProcessStats{
				PidReused:      uint64Ptr(1),
				TombstoneDepth: uint64Ptr(4),
			}, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "process", "stats")
	if err != nil {
		t.Fatalf("process stats: %v", err)
	}
	for _, line := range []string{
		"COUNTER", "pid_reused", "1", "stale_add", "-", "tombstone_depth", "4",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("stdout missing %q:\n%s", line, out)
		}
	}
}

func TestContextStats(t *testing.T) {
	svcs := api.Services{Contexts: fakeContextService{
		stats: func(context.Context) (model.ContextStats, error) {
			return model.ContextStats{
				CtxrootParentUnsettled: uint64Ptr(1),
				UnknownUnregister:      uint64Ptr(2),
				PendingDepth:           uint64Ptr(3),
			}, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "context", "stats")
	if err != nil {
		t.Fatalf("context stats: %v", err)
	}
	for _, line := range []string{
		"COUNTER", "ctxroot_parent_unsettled", "1", "unknown_unregister", "2",
		"pending_depth", "3",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("stdout missing %q:\n%s", line, out)
		}
	}
}

func TestContextWhich(t *testing.T) {
	found := true
	svcs := api.Services{Contexts: fakeContextService{
		which: func(_ context.Context, pid uint32) (uint32, bool, error) {
			return 3, found, nil
		},
	}}
	out, _, err := executeWithServices(t, svcs, "context", "which", "1234")
	if err != nil {
		t.Fatalf("context which: %v", err)
	}
	if out != "3\n" {
		t.Errorf("stdout = %q, want 3", out)
	}

	out, errOut, err := executeWithServices(t, svcs, "context", "which", "1234", "-o", "json")
	if err != nil {
		t.Fatalf("context which json: %v", err)
	}
	if want := "{\n  \"context_id\": 3\n}\n"; out != want {
		t.Errorf("json stdout = %q, want %q", out, want)
	}

	found = false
	out, errOut, err = executeWithServices(t, svcs, "context", "which", "1234")
	if err != nil {
		t.Fatalf("context which not found: %v", err)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if errOut != "pid 1234 has no context\n" {
		t.Errorf("stderr = %q, want hint", errOut)
	}
}

func uint64Ptr(v uint64) *uint64 { return &v }
