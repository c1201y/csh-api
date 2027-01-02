// Package config loads KEY=VALUE environment files and exposes typed accessors.
// It mirrors the semantics of the original Node env.mjs:
//   - comments (#) and blank lines are ignored
//   - single/double quotes are stripped, with escape handling for double quotes
//   - an existing OS environment variable always wins
package config

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
)

// Config holds all runtime settings. Values are read from the environment
// (which is populated from the env file at startup) with defaults applied.
type Config struct {
	mu  sync.RWMutex
	m   map[string]string
	env map[string]string
}

// New snapshots the process environment once so hot paths (per-request Cfg.Get)
// do not pay an os.LookupEnv syscall each time.
func New() *Config {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		if i := strings.IndexByte(kv, '='); i > 0 {
			env[kv[:i]] = kv[i+1:]
		}
	}
	return &Config{m: map[string]string{}, env: env}
}

// LoadEnvFile parses a systemd-style env file and stores values that are not
// already present in the OS environment. Missing files are silently ignored.
func (c *Config) LoadEnvFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) || os.IsPermission(err) {
			return nil
		}
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		line = strings.TrimSpace(line)
		i := strings.IndexByte(line, '=')
		if i <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:i])
		if !validKey(key) {
			continue
		}
		val := unquote(strings.TrimSpace(line[i+1:]))
		c.mu.Lock()
		if _, exists := c.env[key]; !exists {
			if _, already := c.m[key]; !already {
				c.m[key] = val
			}
		}
		c.mu.Unlock()
	}
	return sc.Err()
}

func validKey(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_' || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

func unquote(s string) string {
	if len(s) >= 2 {
		if s[0] == '"' && s[len(s)-1] == '"' {
			v := s[1 : len(s)-1]
			v = strings.ReplaceAll(v, `\n`, "\n")
			v = strings.ReplaceAll(v, `\r`, "\r")
			v = strings.ReplaceAll(v, `\t`, "\t")
			v = strings.ReplaceAll(v, `\"`, `"`)
			v = strings.ReplaceAll(v, `\\`, `\`)
			return v
		}
		if s[0] == '\'' && s[len(s)-1] == '\'' {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// Get returns a config value, checking the OS environment first.
func (c *Config) Get(key, fallback string) string {
	if v, ok := c.env[key]; ok {
		return v
	}
	c.mu.RLock()
	v, ok := c.m[key]
	c.mu.RUnlock()
	if !ok {
		return fallback
	}
	return v
}

// Set overrides a value in memory (used by the admin env editor).
func (c *Config) Set(key, value string) {
	c.mu.Lock()
	c.m[key] = value
	c.mu.Unlock()
}

// Bool returns true for "1", "true", "on", "yes" (case-insensitive).
func (c *Config) Bool(key string, fallback bool) bool {
	v := c.Get(key, "")
	if v == "" {
		return fallback
	}
	switch strings.ToLower(v) {
	case "1", "true", "on", "yes":
		return true
	case "0", "false", "off", "no":
		return false
	}
	return fallback
}

// Int returns an integer value or fallback when absent/invalid.
func (c *Config) Int(key string, fallback int) int {
	v := c.Get(key, "")
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

// Float returns a float value or fallback when absent/invalid.
func (c *Config) Float(key string, fallback float64) float64 {
	v := c.Get(key, "")
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return fallback
	}
	return n
}

// CSV splits a comma-separated value into trimmed, non-empty parts.
func (c *Config) CSV(key string, fallback string) []string {
	v := c.Get(key, fallback)
	out := []string{}
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
