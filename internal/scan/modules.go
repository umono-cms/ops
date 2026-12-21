package scan

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Module is a module of the build list of a ref that its owner deprecated,
// or whose version the ref uses was retracted by its owner.
type Module struct {
	Path       string
	Version    string
	Deprecated string   // the owner's message; "" when the module is not deprecated
	Retracted  []string // the owner's reasons; empty when the version is not retracted
}

// moduleObject is one object of the output of "go list -m -u -json all".
type moduleObject struct {
	Path       string
	Version    string
	Main       bool
	Deprecated string
	Retracted  []string
	Error      *moduleError
}

// moduleError is the error of a module in the output of "go list -m -json".
type moduleError struct {
	Err string
}

// ReadModules reads the output of "go list -m -u -json all" and returns the
// modules that are deprecated or whose version is retracted, sorted by path
// and then version.
func ReadModules(r io.Reader) ([]Module, error) {
	decoder := json.NewDecoder(r)
	modules := []Module{}

	for {
		var object moduleObject
		if err := decoder.Decode(&object); err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		if object.Error != nil {
			return nil, fmt.Errorf("%s: %s", object.Path, object.Error.Err)
		}
		if object.Main {
			continue
		}
		if object.Deprecated == "" && len(object.Retracted) == 0 {
			continue
		}

		modules = append(modules, Module{
			Path:       object.Path,
			Version:    object.Version,
			Deprecated: object.Deprecated,
			Retracted:  object.Retracted,
		})
	}

	slices.SortFunc(modules, func(a, b Module) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Version, b.Version))
	})
	return modules, nil
}
