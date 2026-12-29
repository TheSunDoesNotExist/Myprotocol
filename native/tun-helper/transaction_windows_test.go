package main

import (
	"errors"
	"testing"
)

func TestGuardRollback(t *testing.T) {
	for failure, want := range map[string]string{
		"begin": "begin", "change": "begin change abort",
		"commit": "begin change commit abort", "": "begin change commit",
	} {
		var got string
		step := func(name string) func() error {
			return func() error {
				if got != "" {
					got += " "
				}
				got += name
				if failure == name {
					return errors.New(name)
				}
				return nil
			}
		}
		err := transact(step("begin"), step("change"), step("commit"), func() { _ = step("abort")() })
		if got != want || (err == nil) != (failure == "") {
			t.Fatalf("failure=%q: got %q, err=%v", failure, got, err)
		}
	}
}
