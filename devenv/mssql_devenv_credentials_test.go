package devenv

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v2"
)

// mssqlBlocks are the optional SQL Server devenv blocks that start an
// administrator login. create_docker_compose.sh copies each file into the
// compose project that `make devenv` starts.
var mssqlBlocks = []string{
	"docker/blocks/mssql/docker-compose.yaml",
	"docker/blocks/mssql_tests/docker-compose.yaml",
	"docker/blocks/mssql_tls/docker-compose.yaml",
	"docker/blocks/mssql_arm64/docker-compose.yaml",
}

var mssqlPasswordKeys = []string{"MSSQL_SA_PASSWORD", "MSSQL_PASSWORD"}

// envRef is a compose interpolation of one variable with no default.
var envRef = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*\}$`)

func TestMSSQLDevenvCredentials(t *testing.T) {
	root := moduleRoot(t)

	t.Run("make selects the block", func(t *testing.T) {
		cmd := exec.Command("make", "-n", "devenv", "sources=mssql_tests")
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("make -n devenv: %v\n%s", err, out)
		}
		text := string(out)
		if !strings.Contains(text, "./create_docker_compose.sh mssql_tests") {
			t.Fatalf("devenv target did not assemble mssql_tests:\n%s", text)
		}
		if !strings.Contains(text, "up -d --build") {
			t.Fatalf("devenv target did not start the assembled project:\n%s", text)
		}
	})

	for _, rel := range mssqlBlocks {
		rel := rel
		t.Run(rel, func(t *testing.T) {
			src := filepath.Join(root, "devenv", rel)
			assertMSSQLServicePublishedSecurely(t, src, true)

			block := filepath.Base(filepath.Dir(rel))
			generated := assembleBlock(t, root, block)
			assertMSSQLServicePublishedSecurely(t, generated, false)
		})
	}
}

func assembleBlock(t *testing.T, root, block string) string {
	t.Helper()
	cmd := exec.Command("./create_docker_compose.sh", block)
	cmd.Dir = filepath.Join(root, "devenv")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("create_docker_compose.sh %s: %v\n%s", block, err, out)
	}
	generated := filepath.Join(root, "devenv", "docker-compose.yaml")
	t.Cleanup(func() {
		os.Remove(generated)
		os.Remove(filepath.Join(root, "devenv", "conf.tmp"))
		os.Remove(filepath.Join(root, "devenv", ".env"))
	})
	return generated
}

func assertMSSQLServicePublishedSecurely(t *testing.T, path string, fragment bool) {
	t.Helper()
	doc := loadCompose(t, path, fragment)
	services, _ := doc["services"].(map[any]any)
	if len(services) == 0 {
		t.Fatalf("%s has no services", path)
	}
	sawPassword := false
	for name, raw := range services {
		svc, _ := raw.(map[any]any)
		env, _ := svc["environment"].(map[any]any)
		if !hasMSSQLPassword(env) {
			continue
		}
		sawPassword = true
		for _, key := range mssqlPasswordKeys {
			val, ok := env[key]
			if !ok {
				continue
			}
			text, ok := val.(string)
			if !ok || !envRef.MatchString(text) {
				t.Errorf("%s service %v %s must be an environment reference with no default", path, name, key)
			}
		}
		ports, ok := svc["ports"].([]any)
		if !ok || len(ports) == 0 {
			t.Errorf("%s service %v publishes no ports to check", path, name)
			continue
		}
		for _, port := range ports {
			ip, all, ok := publishedHostIP(port)
			if !ok || all || !loopback(ip) {
				t.Errorf("%s service %v publishes %v outside the loopback interface", path, name, port)
			}
		}
	}
	if !sawPassword {
		t.Fatalf("%s does not configure an MSSQL administrator password", path)
	}
}

func hasMSSQLPassword(env map[any]any) bool {
	if len(env) == 0 {
		return false
	}
	_, sa := env["MSSQL_SA_PASSWORD"]
	_, user := env["MSSQL_PASSWORD"]
	return sa || user
}

func loadCompose(t *testing.T, path string, fragment bool) map[any]any {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if fragment {
		body = append([]byte("services:\n"), body...)
	}
	var doc map[any]any
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return doc
}

// publishedHostIP reports the host address a compose port publishes on.
// A short form with no address, and a long form with no host_ip, publish on
// every interface.
func publishedHostIP(port any) (ip string, allInterfaces, ok bool) {
	switch p := port.(type) {
	case string:
		return shortPortHostIP(p)
	case map[any]any:
		raw, exists := p["host_ip"]
		if !exists {
			return "", true, true
		}
		text, ok := raw.(string)
		if !ok {
			return "", false, false
		}
		return text, false, true
	default:
		return "", false, false
	}
}

func shortPortHostIP(spec string) (ip string, allInterfaces, ok bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", false, false
	}
	if i := strings.LastIndex(spec, "/"); i >= 0 {
		spec = spec[:i]
	}
	if strings.HasPrefix(spec, "[") {
		end := strings.Index(spec, "]")
		if end <= 1 {
			return "", false, false
		}
		return spec[1:end], false, true
	}
	parts := strings.Split(spec, ":")
	switch len(parts) {
	case 1, 2:
		return "", true, true
	case 3:
		return parts[0], false, true
	default:
		return "", false, false
	}
}

func loopback(ip string) bool {
	return ip == "127.0.0.1" || ip == "::1"
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
