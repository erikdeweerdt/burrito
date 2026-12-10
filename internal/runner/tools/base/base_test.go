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

	// The stub records its arguments in a file relative to its working directory, so
	// finding that file in workDir also proves where the command ran.
	stubPath := filepath.Join(dir, "tofu")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > args.txt\n"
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

	gotArgsBytes, err := os.ReadFile(filepath.Join(workDir, "args.txt"))
	if err != nil {
		t.Fatalf("failed to read args recorded in the working dir: %v", err)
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
