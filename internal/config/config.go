package config

import (
	"os"

	"gopkg.in/yaml.v3"
)

type Rule struct {
	Prefix      string   `yaml:"prefix"`
	EnumDomain  string   `yaml:"domain"`
	Nameservers []string `yaml:"nameservers"`
	DNSSEC      *bool    `yaml:"dnssec"`
}

type Config struct {
	Rules   []Rule `yaml:"rules"`
	Default Rule   `yaml:"default"`
}

func Load(path string) (*Config, error) {
	defaultDNSSEC := true
	cfg := &Config{
		Default: Rule{
			EnumDomain:  "e164.arpa",
			Nameservers: []string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"},
			DNSSEC:      &defaultDNSSEC,
		},
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}

	err = yaml.Unmarshal(data, cfg)
	return cfg, err
}
