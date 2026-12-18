package main

import (
	"reflect"
	"testing"
)

func TestMaybeInjectLeasePushOption(t *testing.T) {
	cases := []struct {
		name string
		argv []string
		want []string
	}{
		{
			name: "plain push injects option",
			argv: []string{"git", "push", "origin", "main"},
			want: []string{"git", "push", "-o", "graft.lease=L-42", "origin", "main"},
		},
		{
			name: "push after global flags injects option",
			argv: []string{"git", "-C", "/repo", "-c", "user.name=bot", "push", "origin", "HEAD"},
			want: []string{"git", "-C", "/repo", "-c", "user.name=bot", "push", "-o", "graft.lease=L-42", "origin", "HEAD"},
		},
		{
			name: "existing lease push option is preserved",
			argv: []string{"git", "push", "-o", "graft.lease=L-custom", "origin", "main"},
			want: []string{"git", "push", "-o", "graft.lease=L-custom", "origin", "main"},
		},
		{
			name: "non-push subcommand untouched",
			argv: []string{"git", "fetch", "origin"},
			want: []string{"git", "fetch", "origin"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := maybeInjectLeasePushOption(tc.argv, "L-42")
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
