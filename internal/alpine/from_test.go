package alpine

import (
	"strings"
	"testing"
)

func TestBranchOf(t *testing.T) {
	tests := []struct {
		name       string
		dockerfile string
		want       string
	}{
		{
			"tag and digest",
			"FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e",
			"3.25",
		},
		{
			"patch version",
			"FROM alpine:3.25.1",
			"3.25",
		},
		{
			"library namespace",
			"from library/alpine:3.21 AS base",
			"3.21",
		},
		{
			"platform option",
			"FROM --platform=linux/amd64 docker.io/library/alpine:3.22",
			"3.22",
		},
		{
			"comments and instructions",
			`# a comment
# FROM debian:12

FROM alpine:3.25
RUN echo hi

# another comment
`,
			"3.25",
		},
		{
			"two FROM lines",
			"FROM golang:1.27 AS build\nFROM alpine:3.25\n",
			"3.25",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := BranchOf([]byte(tt.dockerfile))
			if err != nil {
				t.Fatalf("BranchOf: %v", err)
			}
			if got != tt.want {
				t.Errorf("BranchOf = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBranchOfNotAlpine(t *testing.T) {
	tests := []struct {
		name       string
		dockerfile string
		image      string
	}{
		{
			"no tag",
			"FROM alpine",
			"alpine",
		},
		{
			"latest tag",
			"FROM alpine:latest",
			"alpine:latest",
		},
		{
			"edge tag",
			"FROM alpine:edge",
			"alpine:edge",
		},
		{
			"variable tag",
			"FROM alpine:${ALPINE}",
			"alpine:${ALPINE}",
		},
		{
			"other image",
			"FROM debian:12",
			"debian:12",
		},
		{
			"major version only",
			"FROM alpine:3",
			"alpine:3",
		},
		{
			"invalid minor version",
			"FROM alpine:3.x",
			"alpine:3.x",
		},
		{
			"two FROM lines",
			"FROM alpine:3.25 AS base\nFROM debian:12\n",
			"debian:12",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := BranchOf([]byte(tt.dockerfile))
			if err == nil {
				t.Fatal("BranchOf returned no error")
			}
			if want := "not an Alpine branch"; !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not contain %q", err, want)
			}
			if want := tt.image; !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not contain %q", err, want)
			}
		})
	}
}

func TestBranchOfNoFrom(t *testing.T) {
	tests := []struct {
		name       string
		dockerfile string
	}{
		{
			"empty file",
			"",
		},
		{
			"no FROM line",
			"RUN echo hi\n",
		},
		{
			"last FROM line without an image",
			"FROM alpine:3.25\nFROM --platform=linux/amd64\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := BranchOf([]byte(tt.dockerfile))
			if err == nil {
				t.Fatal("BranchOf returned no error")
			}
			if want := "no FROM line with an image"; err.Error() != want {
				t.Errorf("BranchOf error = %q, want %q", err, want)
			}
		})
	}
}
