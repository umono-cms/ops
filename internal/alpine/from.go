package alpine

import (
	"errors"
	"fmt"
	"strings"
)

// The names the image of the base of a Dockerfile can have.
const (
	alpineName        = "alpine"
	alpineLibraryName = "library/alpine"
	alpineDockerName  = "docker.io/library/alpine"
)

// BranchOf returns the Alpine branch of the base image of a Dockerfile: the
// image of its last FROM line, which is the base of the image the Dockerfile
// builds.
func BranchOf(dockerfile []byte) (string, error) {
	image, ok := lastFromImage(dockerfile)
	if !ok {
		return "", errors.New("no FROM line with an image")
	}

	branch, ok := branchOfImage(image)
	if !ok {
		return "", fmt.Errorf("FROM %s: not an Alpine branch", image)
	}
	return branch, nil
}

// lastFromImage returns the image of the last FROM line of dockerfile. ok is
// false when dockerfile has no FROM line, or when its last FROM line has no
// image.
func lastFromImage(dockerfile []byte) (string, bool) {
	var image string
	var found bool

	for _, line := range strings.Split(string(dockerfile), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if !strings.EqualFold(fields[0], "FROM") {
			continue
		}
		image, found = imageOfFromFields(fields[1:])
	}

	return image, found
}

// imageOfFromFields returns the image of a FROM line, without its options. ok
// is false when the line has no image.
func imageOfFromFields(fields []string) (string, bool) {
	for _, field := range fields {
		if strings.HasPrefix(field, "--") {
			continue
		}
		return field, true
	}
	return "", false
}

// branchOfImage returns the Alpine branch of the image named image. ok is
// false when image is not the image of an Alpine branch.
func branchOfImage(image string) (string, bool) {
	name, tag := image, ""
	if i := strings.Index(image, "@"); i >= 0 {
		name = image[:i]
	}
	if i := strings.Index(name, ":"); i >= 0 {
		name, tag = name[:i], name[i+1:]
	}

	switch name {
	case alpineName, alpineLibraryName, alpineDockerName:
	default:
		return "", false
	}

	major, rest, ok := strings.Cut(tag, ".")
	if !ok || !digits(major) {
		return "", false
	}
	minor, patch, ok := strings.Cut(rest, ".")
	if !ok {
		// The tag is MAJOR.MINOR.
		if !digits(minor) {
			return "", false
		}
		return major + "." + minor, true
	}
	// The tag is MAJOR.MINOR.PATCH.
	if !digits(minor) || !digits(patch) {
		return "", false
	}
	return major + "." + minor, true
}
