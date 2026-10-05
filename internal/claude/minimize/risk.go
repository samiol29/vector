package minimize

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Risk flag labels shown next to a permission request (§7.5). They are labels, never decisions.
const (
	FlagNetwork        = "network"
	FlagPackageInstall = "package install"
	FlagDelete         = "delete"
	FlagSudo           = "sudo"
	FlagGitPush        = "git push"
	FlagOutsideProject = "outside project"
	FlagProtectedPath  = "protected path"
)

var (
	reSudo    = regexp.MustCompile(`(?:^|[\s;&|(])(?:sudo|doas)\b`)
	reRM      = regexp.MustCompile(`(?:^|[\s;&|(])rm\s+(?:-[a-zA-Z-]*\s+)*-[a-zA-Z]*[rRf]`)
	reRMDir   = regexp.MustCompile(`(?:^|[\s;&|(])(?:rm|rmdir|unlink|shred)\b`)
	reGitPush = regexp.MustCompile(`(?:^|[\s;&|(])git\s+(?:-[^\s]+\s+(?:[^\s-][^\s]*\s+)?)*push\b`)
	reNetwork = regexp.MustCompile(`(?:^|[\s;&|(])(?:curl|wget|ssh|scp|sftp|rsync|nc|ncat|telnet|ftp|http|https|npx|docker\s+(?:pull|push)|gh)\b|https?://|\bgit@`)
	reGitNet  = regexp.MustCompile(`(?:^|[\s;&|(])git\s+(?:-[^\s]+\s+(?:[^\s-][^\s]*\s+)?)*(?:clone|fetch|pull|push|ls-remote)\b`)
	reInstall = regexp.MustCompile(`(?:^|[\s;&|(])(?:(?:npm|pnpm|yarn|bun)\s+(?:install|i|add|ci|update|upgrade)|pip3?\s+install|python3?\s+-m\s+pip\s+install|brew\s+(?:install|upgrade|reinstall)|cargo\s+(?:install|add)|go\s+(?:install|get)|gem\s+install|apt(?:-get)?\s+install|composer\s+(?:install|require)|poetry\s+add|uv\s+(?:add|pip\s+install)|swift\s+package\s+update)\b`)
	reAbsPath = regexp.MustCompile(`(?:^|[\s='"(])((?:/|~/)[^\s'"();|&<>]*)`)
)

// protectedNames are file or directory names Claude Code guards (docs: protected paths), plus credential stores.
var protectedNames = map[string]bool{
	".git": true, ".claude": true, ".vscode": true, ".idea": true, ".husky": true, ".ssh": true, ".aws": true, ".gnupg": true, ".kube": true,
	".gitconfig": true, ".gitmodules": true, ".bashrc": true, ".bash_profile": true, ".zshrc": true, ".zprofile": true, ".zshenv": true,
	".profile": true, ".ripgreprc": true, ".mcp.json": true, ".claude.json": true, ".npmrc": true, ".netrc": true,
}

// RiskFlags computes the labels for a tool call from its raw tool_input and the session's cwd. The result is
// sorted and de-duplicated; nil means no flags.
func RiskFlags(tool string, raw json.RawMessage, cwd string) []string {
	flags := map[string]bool{}
	var in map[string]json.RawMessage
	_ = json.Unmarshal(raw, &in)
	switch {
	case tool == "Bash" || tool == "PowerShell":
		cmd, _ := str(in, "command")
		flagCommand(cmd, cwd, flags)
	case tool == "WebFetch" || tool == "WebSearch":
		flags[FlagNetwork] = true
	case tool == "Edit" || tool == "Write" || tool == "MultiEdit" || tool == "NotebookEdit" || tool == "Read" || tool == "Grep" || tool == "Glob":
		for _, k := range []string{"file_path", "notebook_path", "path"} {
			if p, ok := str(in, k); ok {
				flagPath(p, cwd, flags)
			}
		}
	case strings.HasPrefix(tool, "mcp__"), tool == "Agent", tool == "Task":
		// opaque: no flags rather than guessed ones
	}
	if len(flags) == 0 {
		return nil
	}
	out := make([]string, 0, len(flags))
	for f := range flags {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

func flagCommand(cmd, cwd string, flags map[string]bool) {
	if reSudo.MatchString(cmd) {
		flags[FlagSudo] = true
	}
	if reRM.MatchString(cmd) || reRMDir.MatchString(cmd) {
		flags[FlagDelete] = true
	}
	if reGitPush.MatchString(cmd) {
		flags[FlagGitPush] = true
	}
	if reNetwork.MatchString(cmd) || reGitNet.MatchString(cmd) {
		flags[FlagNetwork] = true
	}
	if reInstall.MatchString(cmd) {
		flags[FlagPackageInstall] = true
		flags[FlagNetwork] = true // installs fetch from a registry
	}
	for _, m := range reAbsPath.FindAllStringSubmatch(cmd, -1) {
		flagPath(m[1], cwd, flags)
	}
}

func flagPath(p, cwd string, flags map[string]bool) {
	if p == "" {
		return
	}
	switch p {
	case "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/stdin", "/tmp", "/":
		if p == "/" {
			flags[FlagOutsideProject] = true
		}
		return
	}
	for _, seg := range strings.Split(filepath.ToSlash(filepath.Clean(p)), "/") {
		if protectedNames[seg] {
			flags[FlagProtectedPath] = true
			break
		}
	}
	if strings.HasPrefix(p, "~") {
		flags[FlagOutsideProject] = true
		return
	}
	if filepath.IsAbs(p) && cwd != "" {
		rel, err := filepath.Rel(filepath.Clean(cwd), filepath.Clean(p))
		if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			flags[FlagOutsideProject] = true
		}
	} else if strings.HasPrefix(filepath.Clean(p), "..") {
		flags[FlagOutsideProject] = true
	}
}
