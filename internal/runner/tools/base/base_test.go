package base

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestBaseTool_Init(t *testing.T) {
	dir := t.TempDir()
	workDir := filepath.Join(dir, "layer")
	if err := os.MkdirAll(workDir, 0755); err != nil {
		t.Fatalf("failed to create working dir: %v", err)
	}

	argsFile := filepath.Join(dir, "args.txt")
	pwdFile := filepath.Join(dir, "pwd.txt")
	stubPath := filepath.Join(dir, "tofu")
	script := "#!/bin/sh\npwd > \"" + pwdFile + "\"\nprintf '%s\\n' \"$@\" > \"" + argsFile + "\"\n"
	if err := os.WriteFile(stubPath, []byte(script), 0755); err != nil {
		t.Fatalf("failed to write stub executable: %v", err)
	}

	tool := &BaseTool{
		ExecPath: stubPath,
		ToolName: "tofu",
	}

	if err := tool.Init(workDir); err != nil {
		t.Fatalf("Init() returned unexpected error: %v", err)
	}

	if tool.WorkingDir != workDir {
		t.Errorf("WorkingDir = %q, want %q", tool.WorkingDir, workDir)
	}

	gotPwdBytes, err := os.ReadFile(pwdFile)
	if err != nil {
		t.Fatalf("failed to read recorded pwd: %v", err)
	}
	gotPwd := strings.TrimSpace(string(gotPwdBytes))
	wantPwd, err := filepath.EvalSymlinks(workDir)
	if err != nil {
		t.Fatalf("failed to resolve working dir symlinks: %v", err)
	}
	if gotPwd != wantPwd {
		t.Errorf("working dir = %q, want %q", gotPwd, wantPwd)
	}

	gotArgsBytes, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("failed to read recorded args: %v", err)
	}
	gotArgs := strings.Split(strings.TrimSpace(string(gotArgsBytes)), "\n")
	wantArgs := []string{"init", "-no-color"}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Errorf("init args = %v, want %v", gotArgs, wantArgs)
	}
}

func TestBaseTool_Init_Error(t *testing.T) {
	dir := t.TempDir()
	stubPath := filepath.Join(dir, "tofu")
	if err := os.WriteFile(stubPath, []byte("#!/bin/sh\nexit 1\n"), 0755); err != nil {
		t.Fatalf("failed to write stub executable: %v", err)
	}

	tool := &BaseTool{
		ExecPath: stubPath,
		ToolName: "tofu",
	}

	if err := tool.Init(dir); err == nil {
		t.Fatal("Init() returned nil error for failing command")
	}
}
