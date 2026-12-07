package main

import "testing"

func TestResolveOnlyAddress(t *testing.T) {
	tests := []struct {
		name       string
		subFlag    string
		globalFlag string
		envVal     string
		want       string
	}{
		{
			name:       "subcommand flag takes precedence over global and env",
			subFlag:    "  sub@example.com  ",
			globalFlag: "global@example.com",
			envVal:     "env@example.com",
			want:       "sub@example.com",
		},
		{
			name:       "global flag takes precedence over env",
			subFlag:    "   ",
			globalFlag: "  global@example.com ",
			envVal:     "env@example.com",
			want:       "global@example.com",
		},
		{
			name:       "env var used as fallback and trimmed",
			subFlag:    "",
			globalFlag: "",
			envVal:     "\t env@example.com \n",
			want:       "env@example.com",
		},
		{
			name:       "empty when all unset or whitespace",
			subFlag:    " ",
			globalFlag: "\t",
			envVal:     "  ",
			want:       "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveOnlyAddress(tc.subFlag, tc.globalFlag, tc.envVal)
			if got != tc.want {
				t.Errorf("resolveOnlyAddress(%q, %q, %q) = %q, want %q", tc.subFlag, tc.globalFlag, tc.envVal, got, tc.want)
			}
		})
	}
}
