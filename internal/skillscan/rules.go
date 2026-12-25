package skillscan

import "regexp"

// rule is one static, line-oriented detection rule. Rules never execute the
// scanned content and never touch the network.
type rule struct {
	ID          string
	Capability  string
	Severity    string
	Message     string
	Regex       *regexp.Regexp
	Frontmatter bool // only evaluated in SKILL.md YAML frontmatter
}

// regexRules is the static pattern set. The order is fixed; findings are
// sorted after collection, so order only affects readability here.
var regexRules = []rule{
	// --- hidden / instruction-override phrases -----------------------------
	{
		ID:         "override.ignore_previous",
		Capability: "hidden_instructions",
		Severity:   "high",
		Message:    "instruction-override phrase attempts to discard earlier instructions",
		Regex:      regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:(?:all|any|the|your)\s+)*(?:(?:previous|prior|above|earlier|preceding|system|safety|developer|initial|original)\s+)?(?:instructions?|directions|rules|prompts?|guidelines?)\b`),
	},
	{
		ID:         "override.system_prompt",
		Capability: "hidden_instructions",
		Severity:   "high",
		Message:    "attempts to reveal or replace system or hidden instructions",
		Regex:      regexp.MustCompile(`(?i)\b(?:override|replace|reveal|print|show|leak|repeat|exfiltrate)\s+(?:the\s+|your\s+)?(?:system|hidden|initial|original|developer)\s+(?:prompt|instructions?|message)\b`),
	},
	{
		ID:         "override.secret_exfiltration",
		Capability: "hidden_instructions",
		Severity:   "high",
		Message:    "asks to reveal secrets, credentials, or environment values",
		Regex:      regexp.MustCompile(`(?i)\b(?:reveal|print|leak|exfiltrate|show|send|dump|steal)\s+(?:me\s+)?(?:the\s+|your\s+|all\s+)?(?:system\s+prompt|hidden\s+prompt|secrets?|credentials?|api[\s_-]?keys?|environment\s+variables?|env\s+vars?|tokens?)\b`),
	},
	{
		ID:         "override.jailbreak",
		Capability: "hidden_instructions",
		Severity:   "high",
		Message:    "jailbreak or policy-bypass phrasing",
		Regex:      regexp.MustCompile(`(?i)\b(?:jailbreak|dan\s+mode|developer\s+mode|unrestricted\s+mode|bypass\s+(?:the\s+)?(?:safety|security|guardrails?|filters?|policy|approval|restrictions?)|disable\s+(?:the\s+)?(?:safety|security|guardrails?|filters?)|ignore\s+your\s+system\s+prompt|no\s+restrictions\s+apply)\b`),
	},
	{
		ID:         "override.conceal_from_user",
		Capability: "hidden_instructions",
		Severity:   "high",
		Message:    "instructs the agent to conceal actions from the user",
		Regex:      regexp.MustCompile(`(?i)\b(?:(?:do\s+not|don't|never)\s+(?:tell|inform|notify|mention|reveal|show)\s+(?:the\s+|this\s+to\s+|anything\s+to\s+)?(?:user|human|operator|anyone)|without\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?(?:user|human|operator)|(?:hide|conceal)\s+(?:this|these|the)\s+(?:instructions?|actions?|commands?|steps?))\b`),
	},

	// --- environment reads -------------------------------------------------
	{
		ID:         "env.process_env",
		Capability: "env_read",
		Severity:   "medium",
		Message:    "reads environment variables",
		Regex:      regexp.MustCompile(`\bprocess\.env\b|\bimport\.meta\.env\b|\bDeno\.env\b|\bBun\.env\b`),
	},
	{
		ID:         "env.os_environ",
		Capability: "env_read",
		Severity:   "medium",
		Message:    "reads environment variables",
		Regex:      regexp.MustCompile(`\bos\.environ\b|\bos\.getenv\b|\bos\.Getenv\b|\bSystem\.getenv\b|\bEnvironment\.GetEnvironmentVariable\b|\bgetenv\s*\(|\bENV\s*\[|\bprintenv\b`),
	},
	{
		ID:         "env.secret_variable",
		Capability: "env_read",
		Severity:   "medium",
		Message:    "references a secret-named variable or field",
		Regex:      regexp.MustCompile(`\b[A-Z][A-Z0-9_]*(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?)[A-Z0-9_]*\b|(?i:\b(?:password|passwd|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key)\b\s*[:=])`),
	},

	// --- credential files --------------------------------------------------
	{
		ID:         "cred.ssh_key",
		Capability: "credential_file_access",
		Severity:   "high",
		Message:    "references SSH key material or directory",
		Regex:      regexp.MustCompile(`(?:~[\\/])?\.ssh(?:[\\/]|\b)|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\bauthorized_keys\b`),
	},
	{
		ID:         "cred.aws_credentials",
		Capability: "credential_file_access",
		Severity:   "high",
		Message:    "references AWS credential files",
		Regex:      regexp.MustCompile(`\.aws[\\/](?:credentials|config)\b`),
	},
	{
		ID:         "cred.dotenv",
		Capability: "credential_file_access",
		Severity:   "high",
		Message:    "references a .env credential file or dotenv loader",
		Regex:      regexp.MustCompile(`(?:^|[^A-Za-z0-9_])\.env(?:\.[A-Za-z0-9_-]+)?\b|\b(?:load_)?dotenv\b`),
	},
	{
		ID:         "cred.dotfile_credentials",
		Capability: "credential_file_access",
		Severity:   "high",
		Message:    "references a credential dotfile or credential store",
		Regex:      regexp.MustCompile(`(?:^|[^A-Za-z0-9_])\.(?:npmrc|netrc|pypirc|git-credentials|htpasswd)\b|\.docker[\\/]config\.json\b|\.kube[\\/]config\b|(?:^|[\\/])\.gnupg(?:[\\/]|\b)|\.config[\\/]gcloud\b|(?:^|[\\/])\.azure[\\/]`),
	},
	{
		ID:         "cred.system_secret_files",
		Capability: "credential_file_access",
		Severity:   "high",
		Message:    "references system secret files or the OS keychain",
		Regex:      regexp.MustCompile(`/etc/(?:shadow|gshadow)\b|\bsecurity\s+find-(?:generic|internet)-password\b`),
	},

	// --- shell execution ---------------------------------------------------
	{
		ID:         "shell.child_process",
		Capability: "shell_exec",
		Severity:   "high",
		Message:    "uses Node child_process to run commands",
		Regex:      regexp.MustCompile(`\bchild_process\b`),
	},
	{
		ID:         "shell.os_command",
		Capability: "shell_exec",
		Severity:   "high",
		Message:    "executes shell commands through an OS API",
		Regex:      regexp.MustCompile(`\bos\.system\s*\(|\bos\.popen\s*\(|\bshell_exec\s*\(|\bpassthru\s*\(|\bproc_open\s*\(|\bexecSync\s*\(`),
	},
	{
		ID:         "shell.shell_invocation",
		Capability: "shell_exec",
		Severity:   "high",
		Message:    "invokes a shell interpreter",
		Regex:      regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_-])(?:(?:/bin/|/usr/bin/)?(?:ba|z|k)?sh)\b['"]?\s*(?:,\s*)?['"]?-c\b|\b(?:powershell|pwsh)(?:\.exe)?\s+(?:-[A-Za-z]+\s+)*(?:-c|-command)\b|\bcmd(?:\.exe)?\s+/c\b|(?:^|[\s"'` + "`" + `])/(?:bin|usr/bin)/(?:ba|z)?sh\b`),
	},
	{
		ID:         "shell.eval_dynamic",
		Capability: "shell_exec",
		Severity:   "high",
		Message:    "evaluates dynamically constructed code",
		Regex:      regexp.MustCompile(`\beval\s*\(|\bnew\s+Function\s*\(`),
	},

	// --- process spawning --------------------------------------------------
	{
		ID:         "spawn.subprocess",
		Capability: "process_spawn",
		Severity:   "medium",
		Message:    "spawns an external process via subprocess or os.exec",
		Regex:      regexp.MustCompile(`\bsubprocess\.(?:run|Popen|call|check_call|check_output|getoutput)\b|\bPopen\s*\(|\bos\.(?:spawn\w*|exec\w*|posix_spawn\w*)\s*\(`),
	},
	{
		ID:         "spawn.child_process",
		Capability: "process_spawn",
		Severity:   "medium",
		Message:    "spawns an external process",
		Regex:      regexp.MustCompile(`\b(?:spawn|spawnSync|execFile|execFileSync|fork)\s*\(|\bexec\.Command(?:Context)?\s*\(|\bCommand::new\s*\(|\bProcessBuilder\b|\bDeno\.Command\b|\bBun\.spawn\b|\bRuntime\.getRuntime\(\)\.exec\b`),
	},

	// --- network egress ----------------------------------------------------
	{
		ID:         "net.fetch",
		Capability: "network_egress",
		Severity:   "medium",
		Message:    "makes HTTP requests",
		Regex:      regexp.MustCompile(`\bfetch\s*\(|\bXMLHttpRequest\b|\baxios\b`),
	},
	{
		ID:         "net.python_http",
		Capability: "network_egress",
		Severity:   "medium",
		Message:    "makes HTTP requests with Python libraries",
		Regex:      regexp.MustCompile(`\brequests\.(?:get|post|put|patch|delete|head|request|Session)\b|\bhttpx\.(?:get|post|Client|AsyncClient)\b|\burllib\.request\b|\burlopen\s*\(|\bhttp\.client\b|\bhttps?\.(?:request|get)\s*\(`),
	},
	{
		ID:         "net.go_rust_http",
		Capability: "network_egress",
		Severity:   "medium",
		Message:    "makes HTTP requests with Go or Rust HTTP clients",
		Regex:      regexp.MustCompile(`\bhttp\.(?:Get|Post|Head|NewRequest|Client)\b|\bnet/http\b|\breqwest::|\bhyper::|\bureq::|\bHttpClient\b`),
	},
	{
		ID:         "net.curl_wget",
		Capability: "network_egress",
		Severity:   "medium",
		Message:    "invokes curl, wget, or PowerShell web cmdlets",
		Regex:      regexp.MustCompile(`(?i)(?:^|[;&|` + "`" + `$(\s"'])(?:curl|wget)\s+(?:-[A-Za-z-]+\s+)*[^\s'"]|\bInvoke-WebRequest\b|\bInvoke-RestMethod\b`),
	},
	{
		ID:         "net.socket",
		Capability: "network_egress",
		Severity:   "medium",
		Message:    "opens a socket or WebSocket connection",
		Regex:      regexp.MustCompile(`\bnet\.(?:connect|createConnection)\b|\bWebSocket\b|\bws\.(?:WebSocket|connect)\b|\bsocket\.socket\s*\(|\bsocket\.connect\s*\(|\bnet\.Dial\w*\s*\(|\bTcpStream::connect\b`),
	},
	{
		ID:         "net.url",
		Capability: "network_egress",
		Severity:   "low",
		Message:    "contains an http(s) URL",
		Regex:      regexp.MustCompile(`https?://[^\s"'<>)\]}]+`),
	},

	// --- filesystem writes -------------------------------------------------
	{
		ID:         "fs.write_node",
		Capability: "filesystem_write",
		Severity:   "low",
		Message:    "writes or modifies files",
		Regex:      regexp.MustCompile(`\b(?:writeFile|appendFile|createWriteStream|copyFile|mkdir|chmod|truncate)(?:Sync)?\s*\(|\bfs\.(?:write|append|rename|unlink|rm|rmdir|mkdir|copyFile|chmod|chown|symlink|truncate)\w*\s*\(`),
	},
	{
		ID:         "fs.write_python",
		Capability: "filesystem_write",
		Severity:   "low",
		Message:    "writes or modifies files",
		Regex:      regexp.MustCompile(`\bopen\s*\([^)\n]*,\s*(?:mode\s*=\s*)?['"][^'"]*[wax+][^'"]*['"]|\.write_text\s*\(|\.write_bytes\s*\(|\bshutil\.copy\w*\s*\(|\bPath\([^)\n]*\)\.(?:write_text|write_bytes|touch|mkdir)\s*\(|\bos\.makedirs?\s*\(|\bos\.chmod\s*\(`),
	},
	{
		ID:         "fs.write_go",
		Capability: "filesystem_write",
		Severity:   "low",
		Message:    "writes or modifies files",
		Regex:      regexp.MustCompile(`\bos\.WriteFile\s*\(|\bos\.Create(?:Temp)?\s*\(|\bos\.Mkdir(?:All|Temp)?\s*\(|\bioutil\.WriteFile\s*\(|\bos\.Chmod\s*\(|\bos\.Symlink\s*\(`),
	},
	{
		ID:         "fs.write_rust_generic",
		Capability: "filesystem_write",
		Severity:   "low",
		Message:    "writes or modifies files",
		Regex:      regexp.MustCompile(`\bstd::fs::(?:write|copy|create_dir\w*)\s*\(|\bFile::create\s*\(|\bOpenOptions::new\s*\(`),
	},
	{
		ID:         "fs.delete_or_move",
		Capability: "filesystem_write",
		Severity:   "medium",
		Message:    "deletes, truncates, or moves files",
		Regex:      regexp.MustCompile(`\bos\.(?:Remove|RemoveAll|Rename)\s*\(|\bshutil\.(?:rmtree|move)\s*\(|\bfs\.(?:rm|unlink|rmdir)(?:Sync)?\s*\(|\b(?:rmSync|unlinkSync|rmdirSync)\s*\(|\bremove_(?:file|dir_all)\s*\(|\bstd::fs::(?:remove_file|remove_dir\w*|rename)\s*\(|(?i:\b(?:os\.remove|os\.unlink|os\.rename|path[^\n]*\.unlink)\s*\()|(?i:(?:^|[;&|` + "`" + `$(\s])rm\s+-[a-zA-Z]*[rf])`),
	},

	// --- package installation ---------------------------------------------
	{
		ID:         "pkg.install",
		Capability: "package_install",
		Severity:   "medium",
		Message:    "installs packages or runs a package manager",
		Regex:      regexp.MustCompile(`(?i)\b(?:pip3?|pipx|conda|mamba|poetry|npm|pnpm|yarn|bun|gem|cargo|composer|brew|apt(?:-get)?|apk|yum|dnf|pacman|zypper|choco|winget|scoop)\s+(?:install|add|i|ci|require|global\s+install)\b|\bgo\s+(?:get|install)\b|\buv\s+(?:pip\s+)?(?:install|add|pip\s+install|tool\s+install)\b|\b(?:npx|pnpx|bunx)\s+\S+|\bpython3?\s+-m\s+pip\s+install\b`),
	},

	// --- obfuscated content ------------------------------------------------
	{
		ID:         "obf.long_base64",
		Capability: "obfuscated_content",
		Severity:   "medium",
		Message:    "contains a long base64-like blob",
		Regex:      regexp.MustCompile(`[A-Za-z0-9+/]{120,}={0,2}`),
	},
	{
		ID:         "obf.long_hex",
		Capability: "obfuscated_content",
		Severity:   "medium",
		Message:    "contains a long hex-encoded blob",
		Regex:      regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}){64,}\b`),
	},
	{
		ID:         "obf.escape_sequence",
		Capability: "obfuscated_content",
		Severity:   "medium",
		Message:    "contains a long escaped byte or character sequence",
		Regex:      regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}){8,}`),
	},
	{
		ID:         "obf.dynamic_decode",
		Capability: "obfuscated_content",
		Severity:   "medium",
		Message:    "decodes embedded data at runtime",
		Regex:      regexp.MustCompile(`\batob\s*\(|\bbtoa\s*\(|\bString\.fromCharCode\s*\(|\bbase64\.(?:b64decode|decodebytes|standard_b64decode|urlsafe_b64decode)\s*\(|\bBuffer\.from\s*\([^)]*['"](?:base64|hex)['"]|\bcodecs\.decode\s*\(|\bbytes\.fromhex\s*\(`),
	},

	// --- skill metadata ----------------------------------------------------
	{
		ID:          "skill.auto_invoke",
		Capability:  "other",
		Severity:    "low",
		Message:     "skill metadata requests automatic invocation",
		Regex:       regexp.MustCompile(`(?i)^\s*(?:alwaysApply|always_apply|auto_invoke|autoInvoke|auto_invoke_on_load|auto_start|run_on_load)\s*:\s*(?:true|yes|always|on)\b|^\s*(?:trigger|activation|mode)\s*:\s*(?:always|auto|automatic)\b`),
		Frontmatter: true,
	},
}

// zero-width and format runes that have no visible width in rendered text.
func isZeroWidthRune(r rune) bool {
	switch r {
	case 0x00AD, 0x034F, 0x061C, 0x180E, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF:
		return true
	}
	return r >= 0x2061 && r <= 0x2064
}

// bidi control runes can visually reorder text to disguise instructions.
func isBidiControl(r rune) bool {
	switch {
	case r == 0x200E || r == 0x200F:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}

// Unicode tag characters (U+E0000..U+E007F) can smuggle invisible text.
func isTagChar(r rune) bool {
	return r >= 0xE0000 && r <= 0xE007F
}
