// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// GH-013 (proposed for doc 07) — no CI checkout leaves the job token in
// .git/config. Every actions/checkout step sets `persist-credentials: false`,
// unless the step genuinely pushes; such a step carries an inline
// `# persist-credentials-allowed: <reason>` comment inside the step.
//
// Dependency update checks (.github/dependabot.yml) cover the four ecosystems
// the repo ships, weekly.

var (
	checkoutUses = regexp.MustCompile(`^\s*(?:-\s+)?uses:\s*actions/checkout@`)
	persistFalse = regexp.MustCompile(`^\s*persist-credentials:\s*false\s*(#.*)?$`)
)

func indentOf(s string) int { return len(s) - len(strings.TrimLeft(s, " ")) }

// checkoutViolations returns "file:line" for each checkout step in text that
// neither sets persist-credentials: false nor carries an allow comment.
func checkoutViolations(name, text string) []string {
	lines := strings.Split(text, "\n")
	var bad []string
	for i, l := range lines {
		if !checkoutUses.MatchString(l) {
			continue
		}
		// Find the step's "- " line, then read until the next step or a
		// dedent below the step's keys.
		start := i
		for start > 0 && !strings.HasPrefix(strings.TrimLeft(lines[start], " "), "- ") {
			start--
		}
		dash := indentOf(lines[start])
		ok := false
		for j := start; j < len(lines); j++ {
			t := strings.TrimSpace(lines[j])
			if j > start && t != "" && !strings.HasPrefix(t, "#") && indentOf(lines[j]) <= dash {
				break
			}
			if persistFalse.MatchString(lines[j]) || strings.Contains(lines[j], "persist-credentials-allowed:") {
				ok = true
				break
			}
		}
		if !ok {
			bad = append(bad, name+":"+strconv.Itoa(i+1))
		}
	}
	return bad
}

func TestGH013EveryCheckoutDropsItsCredentials(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows found (err=%v)", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range checkoutViolations(filepath.Base(f), string(b)) {
			t.Errorf("%s: actions/checkout without `persist-credentials: false` (or a `# persist-credentials-allowed: <why>` comment)", v)
		}
	}
}

func TestGH013TheCheckoutGateCatchesAMissingSetting(t *testing.T) {
	bare := "    steps:\n      - name: Check out\n        uses: actions/checkout@abc # v1\n      - run: true\n"
	if got := checkoutViolations("x.yml", bare); len(got) != 1 {
		t.Errorf("bare checkout: got %v, want one violation", got)
	}
	other := "      - uses: actions/checkout@abc\n        with:\n          fetch-depth: 0\n      - run: echo persist-credentials: false\n"
	if got := checkoutViolations("x.yml", other); len(got) != 1 {
		t.Errorf("checkout with only fetch-depth: got %v, want one violation", got)
	}
	good := "      - uses: actions/checkout@abc\n        with:\n          persist-credentials: false\n"
	allowed := "      - uses: actions/checkout@abc\n        # persist-credentials-allowed: pushes the tag\n"
	for _, s := range []string{good, allowed} {
		if got := checkoutViolations("x.yml", s); len(got) != 0 {
			t.Errorf("got %v, want none for %q", got, s)
		}
	}
}

func TestGH013DependabotCoversEveryEcosystemWeekly(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, ".github", "dependabot.yml"))
	if err != nil {
		t.Fatalf("dependabot config missing: %v", err)
	}
	text := string(b)
	for _, eco := range []string{"gomod", "npm", "github-actions", "docker"} {
		if !strings.Contains(text, "package-ecosystem: "+eco) {
			t.Errorf("dependabot.yml has no %s ecosystem", eco)
		}
	}
	if n := strings.Count(text, "interval: weekly"); n < 4 {
		t.Errorf("dependabot.yml has %d weekly schedules, want 4", n)
	}
	if !strings.Contains(text, `directory: "/web"`) {
		t.Errorf("dependabot.yml npm entry does not point at /web")
	}
}

// GH-014 (proposed for doc 07) — an image stage held back on purpose is not
// moved by a dependency update.
//
// MEASURED twice: a dependency update moved the backup stage from the base
// release it is held at to the next one, which no longer packages the
// database major the backup needs. The image did not build, and the update
// could not merge. A stage is held back when the same base image is used at
// two different releases in the Dockerfile; the bot then has to be told to
// leave that image's release alone. Digest updates within a release stay.
func TestGH014TheBotLeavesAHeldBackBaseImageAtItsRelease(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	df, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := os.ReadFile(filepath.Join(root, ".github", "dependabot.yml"))
	if err != nil {
		t.Fatal(err)
	}
	from := regexp.MustCompile(`(?m)^FROM (?:--platform=\S+ )?([a-z0-9./-]+):([A-Za-z0-9._-]+)@sha256:`)
	tags := map[string]map[string]bool{}
	for _, m := range from.FindAllStringSubmatch(string(df), -1) {
		if tags[m[1]] == nil {
			tags[m[1]] = map[string]bool{}
		}
		tags[m[1]][m[2]] = true
	}
	held := 0
	for image, seen := range tags {
		if len(seen) < 2 {
			continue
		}
		held++
		if missing := heldBackImageNotIgnored(string(cfg), image); missing != "" {
			t.Errorf("the Dockerfile holds a stage of %s back at an older release, and dependabot.yml %s", image, missing)
		}
	}
	if held == 0 {
		t.Skip("no base image is used at two releases, so nothing is held back")
	}
}

// heldBackImageNotIgnored says what dependabot.yml lacks for the bot to leave
// image's release alone, or "" when nothing is missing.
func heldBackImageNotIgnored(cfg, image string) string {
	at := strings.Index(cfg, `- dependency-name: "`+image+`"`)
	if at < 0 || !strings.Contains(cfg[:at], "ignore:") {
		return "has no ignore entry for it"
	}
	entry := cfg[at:]
	if next := strings.Index(entry[1:], "- dependency-name:"); next >= 0 {
		entry = entry[:next+1]
	}
	for _, kind := range []string{"version-update:semver-major", "version-update:semver-minor"} {
		if !strings.Contains(entry, `"`+kind+`"`) {
			return "does not ignore " + kind + " for it"
		}
	}
	return ""
}

func TestGH014TheHeldBackCheckCatchesAMissingRule(t *testing.T) {
	const good = "    ignore:\n      - dependency-name: \"alpine\"\n        update-types: [\"version-update:semver-major\", \"version-update:semver-minor\"]\n"
	if got := heldBackImageNotIgnored(good, "alpine"); got != "" {
		t.Errorf("a complete rule is reported as %q", got)
	}
	for _, bad := range []string{
		"",
		"    ignore:\n      - dependency-name: \"node\"\n        update-types: [\"version-update:semver-major\", \"version-update:semver-minor\"]\n",
		"    ignore:\n      - dependency-name: \"alpine\"\n        update-types: [\"version-update:semver-major\"]\n",
		"      - dependency-name: \"alpine\"\n        update-types: [\"version-update:semver-major\", \"version-update:semver-minor\"]\n",
	} {
		if heldBackImageNotIgnored(bad, "alpine") == "" {
			t.Errorf("an incomplete rule passed: %q", bad)
		}
	}
}

// GH-015 (proposed for doc 07) — the browser driver is not moved by a
// dependency update on its own.
//
// MEASURED: a grouped update moved the driver package one release ahead of
// the browser image the visual job runs in. The job refuses that mismatch,
// the check is not a required one, and main went red. The driver, the image
// digest and the committed baselines move together, by hand.
func TestGH015TheBotLeavesTheBrowserDriverToTheImage(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	ci, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := os.ReadFile(filepath.Join(root, ".github", "dependabot.yml"))
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := os.ReadFile(filepath.Join(root, "web", "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	image := regexp.MustCompile(`image: mcr\.microsoft\.com/playwright:v([0-9.]+)-`).FindStringSubmatch(string(ci))
	if image == nil {
		t.Skip("no job runs in a pinned browser image")
	}
	driver := regexp.MustCompile(`"@playwright/test": "([0-9.]+)"`).FindStringSubmatch(string(pkg))
	if driver == nil {
		t.Fatal("web/package.json does not pin @playwright/test to one exact version")
	}
	if driver[1] != image[1] {
		t.Errorf("the driver is %s and the browser image is %s; they move together", driver[1], image[1])
	}
	at := strings.Index(string(cfg), `- dependency-name: "@playwright/test"`)
	if at < 0 || !strings.Contains(string(cfg)[:at], "ignore:") {
		t.Errorf("dependabot.yml has no ignore entry for @playwright/test, so an update moves the driver away from the image")
	}
}

// GH-016 (PROPOSED for doc 07): the age library is held below 1.4 on purpose.
// From 1.4.0 it seals to a Secure Enclave recipient with a `p256tagv2`
// stanza, which the Secure Enclave plugin an operator has installed does not
// open (measured 2026-12-30 with plugin 0.2.1: "no identity matched any of
// the recipients"). The core seals the CA's unlock material and the trust
// backup to such a recipient, so the bump would seal files their owner
// cannot open. While go.mod holds the library back, the bot must be told to
// leave it; moving it is done by hand, with the plugin.
func TestGH016TheBotLeavesTheAgeLibraryHeldBack(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	mod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := os.ReadFile(filepath.Join(root, ".github", "dependabot.yml"))
	if err != nil {
		t.Fatal(err)
	}
	v := regexp.MustCompile(`filippo\.io/age v1\.([0-9]+)\.`).FindStringSubmatch(string(mod))
	if v == nil {
		t.Fatal("go.mod does not require filippo.io/age v1")
	}
	if len(v[1]) > 1 || v[1] >= "4" {
		t.Skip("the age library is no longer held back")
	}
	at := strings.Index(string(cfg), `- dependency-name: "filippo.io/age"`)
	if at < 0 || !strings.Contains(string(cfg)[:at], "ignore:") {
		t.Errorf("dependabot.yml has no ignore entry for filippo.io/age, so an update moves it to a release whose sealed files the installed plugin cannot open")
	}
}
