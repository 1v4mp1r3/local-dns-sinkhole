package rules

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

type Action string

const (
	ActionAllow Action = "allow"
	ActionBlock Action = "block"
	ActionPass  Action = "pass"
)

type Config struct {
	AllowExact  []string `json:"allow_exact"`
	BlockExact  []string `json:"block_exact"`
	BlockSuffix []string `json:"block_suffix"`
	BlockRegex  []string `json:"block_regex"`
}

type Decision struct {
	Action Action `json:"action"`
	Rule   string `json:"rule,omitempty"`
}

type Matcher struct {
	allowExact  map[string]string
	blockExact  map[string]string
	blockSuffix map[string]string
	blockRegex  []compiledRegex
}

type compiledRegex struct {
	raw string
	re  *regexp.Regexp
}

func New(config Config) (*Matcher, error) {
	m := &Matcher{
		allowExact:  make(map[string]string),
		blockExact:  make(map[string]string),
		blockSuffix: make(map[string]string),
	}
	for _, value := range config.AllowExact {
		name := normalize(value)
		m.allowExact[name] = "allow_exact:" + name
	}
	for _, value := range config.BlockExact {
		name := normalize(value)
		m.blockExact[name] = "block_exact:" + name
	}
	for _, value := range config.BlockSuffix {
		name := normalize(value)
		m.blockSuffix[name] = "block_suffix:" + name
	}
	for _, value := range config.BlockRegex {
		re, err := regexp.Compile(value)
		if err != nil {
			return nil, err
		}
		m.blockRegex = append(m.blockRegex, compiledRegex{raw: value, re: re})
	}
	return m, nil
}

func Load(paths ...string) (*Matcher, error) {
	cfg := Config{}
	for _, path := range paths {
		if path == "" {
			continue
		}
		loaded, err := loadOne(path)
		if err != nil {
			return nil, err
		}
		cfg.AllowExact = append(cfg.AllowExact, loaded.AllowExact...)
		cfg.BlockExact = append(cfg.BlockExact, loaded.BlockExact...)
		cfg.BlockSuffix = append(cfg.BlockSuffix, loaded.BlockSuffix...)
		cfg.BlockRegex = append(cfg.BlockRegex, loaded.BlockRegex...)
	}
	return New(cfg)
}

func (m *Matcher) Decide(name string) Decision {
	name = normalize(name)
	if rule, ok := m.allowExact[name]; ok {
		return Decision{Action: ActionAllow, Rule: rule}
	}
	if rule, ok := m.blockExact[name]; ok {
		return Decision{Action: ActionBlock, Rule: rule}
	}
	for suffix, rule := range m.blockSuffix {
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return Decision{Action: ActionBlock, Rule: rule}
		}
	}
	for _, item := range m.blockRegex {
		if item.re.MatchString(name) {
			return Decision{Action: ActionBlock, Rule: "block_regex:" + item.raw}
		}
	}
	return Decision{Action: ActionPass}
}

func loadOne(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		var cfg Config
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return Config{}, err
		}
		return cfg, nil
	}
	return parseList(string(raw)), nil
}

func parseList(raw string) Config {
	cfg := Config{}
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "allow "):
			cfg.AllowExact = append(cfg.AllowExact, strings.TrimSpace(strings.TrimPrefix(line, "allow ")))
		case strings.HasPrefix(line, "suffix "):
			cfg.BlockSuffix = append(cfg.BlockSuffix, strings.TrimSpace(strings.TrimPrefix(line, "suffix ")))
		case strings.HasPrefix(line, "regex "):
			cfg.BlockRegex = append(cfg.BlockRegex, strings.TrimSpace(strings.TrimPrefix(line, "regex ")))
		default:
			cfg.BlockExact = append(cfg.BlockExact, line)
		}
	}
	return cfg
}

func normalize(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimSuffix(name, ".")
	return name
}

func (d Decision) String() string {
	if d.Rule == "" {
		return string(d.Action)
	}
	return fmt.Sprintf("%s:%s", d.Action, d.Rule)
}
