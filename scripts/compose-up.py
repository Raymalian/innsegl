#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""compose-up.py: `docker compose ... up`, and every service whose start-read
inputs changed is recreated (OPS-165).

    scripts/compose-up.py <compose global args...> up <up args...> [services]

WHY. `docker compose up` recreates a service only when its OWN definition
changed. A long-running service reads its config and key files once, at
start; when a one-shot rewrites one of them, or an update changes a
checked-in config it mounts, the definition is the same and the service keeps
what it read days ago. Measured on a live core 2026-10-09: innsegl-credentials
generated new object-store keys, innsegl-s3-identities rewrote identities.json,
innsegl-s3 (up four days) kept the old keys, innsegl-object-init was refused,
and the update stopped with the core down.

WHAT THIS DOES, in three steps.

  1. The one-shots that write a volume a long-running service reads run first
     (`up -d` of those one-shots, then waited for), with every running
     service's label held at its current value so nothing else moves.
  2. Every long-running service's start-read inputs are hashed: each volume
     it mounts read-only (unless a long-running service writes that volume:
     that is live state, not an input), and each read-only bind mount from
     inside this repository. The hash goes into the service's
     `dev.innsegl.inputs` label through INNSEGL_INPUTS_<SERVICE>, which the
     compose file names.
  3. The `up` asked for runs with those values. A changed label is a changed
     definition, so compose recreates exactly the services whose inputs
     changed, and no others.
  4. With `-d`, every long-running service the `up` started or replaced is
     waited for (#573): healthy when it has a health check, running and
     unrestarted for a few seconds when it has none. One that stops, keeps
     restarting, turns unhealthy or is not up within INNSEGL_UP_WAIT_TIMEOUT
     seconds (600) fails the run: exit 1, its name and its last log lines.
     The clock starts when compose returns, after every old container has
     stopped, so a slow stop is never counted against the new one. A service
     the `up` left alone is not waited for.

`list` prints each long-running service's inputs and the variable it needs,
without touching a container:

    scripts/compose-up.py <compose global args...> list

`state` says what an `up` of the same services would be working from, and
whether they are up, in one line (ADR-0088). It starts and changes nothing:

    scripts/compose-up.py <compose global args...> state [--reads PATH]... [services]

    <fingerprint> settled|unsettled

The fingerprint covers the rendered definition of the named services and
what they depend on, the content of every PATH given, the content of every
path of this repository one of them mounts, the ID of every image they run,
and the content of every volume one of them reads at start. It is
the same until one of those changes. `settled` means every long-running
service among them is running, not restarting, and healthy where it has a
health check. `make update` skips a step whose fingerprint it recorded and
which is settled; it has to be called with the settings the `up` is.
"""

import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import time

LABEL = "dev.innsegl.inputs"
# Up flags that take a value; every other flag is a switch.
VALUE_FLAGS = {"--scale", "-t", "--timeout", "--wait-timeout", "--pull",
               "--exit-code-from", "--attach", "--no-attach", "--attach-dependencies"}
REPO = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


def say(msg):
    print("compose-up: " + msg, file=sys.stderr, flush=True)


def fail(msg, code=1):
    say("FAIL: " + msg)
    sys.exit(code)


def var_for(service):
    return "INNSEGL_INPUTS_" + re.sub(r"[^A-Z0-9]", "_", service.upper())


def long_running(svc):
    r = svc.get("restart") or ""
    return r in ("always", "unless-stopped") or r.startswith("on-failure")


def one_shot(svc):
    return (svc.get("restart") or "no") == "no"


def inputs(cfg, cfg_all):
    """{service: [(kind, ident, target)]} for every long-running service.
    What counts as live state is decided over every profile (cfg_all), so a
    service's inputs do not depend on which profiles are on."""
    services = cfg.get("services") or {}
    vols = cfg.get("volumes") or {}
    live_written = set()
    for s in (cfg_all.get("services") or {}).values():
        if long_running(s):
            for m in s.get("volumes") or []:
                if m.get("type") == "volume" and not m.get("read_only"):
                    live_written.add(m.get("source"))
    out = {}
    for name, s in services.items():
        if not long_running(s):
            continue
        found = []
        for m in s.get("volumes") or []:
            if not m.get("read_only"):
                continue
            src, tgt = m.get("source") or "", m.get("target") or ""
            if m.get("type") == "volume" and src and src not in live_written:
                real = (vols.get(src) or {}).get("name") or src
                found.append(("volume", real, tgt))
            elif m.get("type") == "bind":
                path = os.path.realpath(src)
                if path == REPO or path.startswith(REPO + os.sep):
                    found.append(("bind", path, tgt))
        out[name] = sorted(found)
    return out


def writers(cfg, ins, closure):
    """The one-shots in closure that write a volume some service reads."""
    services = cfg.get("services") or {}
    vols = cfg.get("volumes") or {}
    read = {ident for lst in ins.values() for kind, ident, _ in lst if kind == "volume"}
    out = []
    for name in sorted(closure):
        s = services.get(name) or {}
        if not one_shot(s):
            continue
        for m in s.get("volumes") or []:
            if m.get("type") == "volume" and not m.get("read_only"):
                real = (vols.get(m.get("source")) or {}).get("name") or m.get("source")
                if real in read:
                    out.append(name)
                    break
    return out


def closure_of(cfg, named, no_deps):
    services = cfg.get("services") or {}
    if not named:
        return set(services)
    seen, todo = set(), list(named)
    while todo:
        n = todo.pop()
        if n in seen or n not in services:
            continue
        seen.add(n)
        if not no_deps:
            todo.extend((services[n].get("depends_on") or {}).keys())
    return seen


def docker(*args, check=True, capture=True, env=None):
    p = subprocess.run(["docker", *args], capture_output=capture, env=env)
    if check and p.returncode != 0:
        err = p.stderr.decode(errors="replace").strip() if capture else ""
        fail("docker %s: exit %d %s" % (" ".join(args[:3]), p.returncode, err))
    return p


def hash_tar(data):
    """sha256 over the files of a `docker cp` tar: names (first component
    stripped) and contents, never times or owners."""
    h = hashlib.sha256()
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        members = sorted(tf.getmembers(), key=lambda m: m.name)
        for m in members:
            rel = m.name.split("/", 1)[1] if "/" in m.name else ""
            base = os.path.basename(m.name)
            if ".tmp." in base or base.endswith(".partial"):
                continue
            if m.isfile():
                h.update(b"f\0" + rel.encode() + b"\0")
                h.update(hashlib.sha256(tf.extractfile(m).read()).digest())
            elif m.issym():
                h.update(b"l\0" + rel.encode() + b"\0" + m.linkname.encode() + b"\0")
    return h.hexdigest()


def hash_path(path, skip_docs=False):
    """skip_docs leaves Markdown out of a declared directory: a page beside
    the configuration is not something a service or a step reads."""
    h = hashlib.sha256()
    if os.path.isfile(path):
        with open(path, "rb") as f:
            h.update(hashlib.sha256(f.read()).digest())
        return h.hexdigest()
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for fn in sorted(files):
            if skip_docs and fn.endswith(".md"):
                continue
            p = os.path.join(root, fn)
            rel = os.path.relpath(p, path)
            if os.path.islink(p):
                h.update(b"l\0" + rel.encode() + b"\0" + os.readlink(p).encode() + b"\0")
            else:
                with open(p, "rb") as f:
                    h.update(b"f\0" + rel.encode() + b"\0" + hashlib.sha256(f.read()).digest())
    return h.hexdigest()


RECIPE_PATH = re.compile(r"(?:scripts|deploy/compose)/[A-Za-z0-9_.][A-Za-z0-9_./-]*")
RECIPE_SIBLING = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:sh|py)")


def recipe_value(target):
    """`recipe`: what a step runs, one entry a file (ADR-0092) — the recipe of
    <target> as make renders it for an update step, the scripts that names,
    and the scripts those name. A script is followed by the paths it names
    under scripts/ and deploy/compose/, and by the scripts it names that sit
    beside it. A self-test and a Markdown page are never followed: no step
    runs one, and scripts name both in their comments.

    The deployment gate is left out (`-o deploy-gate`): it decides whether
    the step may run, not what the step does. INNSEGL_UPDATE_SHARED_DONE=1
    is how the update runs a step, so that is the recipe rendered."""
    p = subprocess.run(["make", "-n", "--no-print-directory", "-o", "deploy-gate",
                        "INNSEGL_UPDATE_SHARED_DONE=1", target],
                       cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode != 0:
        fail("recipe: make could not render %s: %s" % (target, p.stderr.decode(errors="replace").strip()[-300:]))
    text = p.stdout.decode(errors="replace")
    parts = {"recipe " + target: hashlib.sha256(text.encode()).hexdigest()}

    def named(text, beside):
        found = set()
        for m in RECIPE_PATH.findall(text):
            found.add(os.path.join(REPO, m.rstrip("./")))
        if beside:
            for m in RECIPE_SIBLING.findall(text):
                found.add(os.path.join(beside, m))
        return found

    seen, todo = set(), sorted(named(text, None))
    while todo:
        path = os.path.realpath(todo.pop())
        if path in seen or not os.path.isfile(path) or not path.startswith(REPO + os.sep):
            continue
        if path.endswith("-selftest.sh") or path.endswith(".md"):
            continue
        # The settings file is not an input by its bytes (ADR-0098): a script
        # that names it reads a setting from it, and a setting is an input
        # where it lands.
        if os.path.basename(path) == ".env":
            continue
        seen.add(path)
        with open(path, "rb") as f:
            body = f.read()
        if b"\0" not in body[:4096]:
            # A script names many others in its comments and runs none of
            # them from there: comment lines are not followed.
            code = "\n".join(line for line in body.decode(errors="replace").splitlines()
                             if not line.lstrip().startswith("#"))
            todo.extend(named(code, os.path.dirname(path)))
    for path in sorted(seen):
        parts["script " + os.path.relpath(path, REPO)] = hash_path(path)
    return parts


def fingerprint(parts):
    h = hashlib.sha256()
    for label in sorted(parts):
        h.update(("%s\0%s\n" % (label, parts[label])).encode())
    return h.hexdigest()


def file_hashes(path, skip_docs=False):
    """Each file under path with its own hash, as (path relative to the
    checkout, hash): a step's inputs are named one file at a time, so an
    update can say which one changed (ADR-0092).

    skip_docs is for a declared path, and leaves out two kinds of file that
    are there and are not inputs by their bytes: a Markdown page, and the
    settings file `.env` (ADR-0098). A setting reaches a step through the
    definition compose renders with it and through the recipe make renders,
    and both are inputs of their own. Hashed as a file, one new line ran
    every step, whichever service it was for."""
    if os.path.isfile(path):
        return [(os.path.relpath(path, REPO), hash_path(path))]
    out = []
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for fn in sorted(files):
            if skip_docs and (fn.endswith(".md") or fn == ".env"):
                continue
            p = os.path.join(root, fn)
            if os.path.islink(p):
                out.append((os.path.relpath(p, REPO), "link:" + os.readlink(p)))
            else:
                out.append((os.path.relpath(p, REPO), hash_path(p)))
    return out


def hash_volume(name, cache):
    """The volume's content, read through a container that already mounts it.
    No container of our own: the one-shot that wrote it, or its reader, is
    there to read it through."""
    if name in cache:
        return cache[name]
    if docker("volume", "inspect", name, check=False).returncode != 0:
        # Compose is about to create it empty: the same value an empty
        # volume reads as, so the next run does not see a change.
        cache[name] = hashlib.sha256().hexdigest()
        return cache[name]
    ids = docker("ps", "-a", "--filter", "volume=" + name, "--format", "{{.ID}}").stdout.decode().split()
    value = "unread"
    for cid in ids:
        mounts = json.loads(docker("inspect", "-f", "{{json .Mounts}}", cid).stdout or b"[]")
        dest = next((m["Destination"] for m in mounts
                     if m.get("Type") == "volume" and m.get("Name") == name), None)
        if not dest:
            continue
        p = docker("cp", cid + ":" + dest + "/.", "-", check=False)
        if p.returncode == 0:
            value = hash_tar(p.stdout)
            break
    cache[name] = value
    return value


def compose_config(gargs):
    p = subprocess.run(["docker", "compose", *gargs, "config", "--format", "json"],
                       capture_output=True)
    if p.returncode != 0:
        fail("docker compose config: " + p.stderr.decode(errors="replace").strip())
    return json.loads(p.stdout)


def current_labels(cfg):
    project = cfg.get("name") or ""
    p = docker("ps", "-a", "--filter", "label=com.docker.compose.project=" + project,
               "--format", '{{.Label "com.docker.compose.service"}}\t{{.Label "' + LABEL + '"}}')
    out = {}
    for line in p.stdout.decode().splitlines():
        svc, _, val = line.partition("\t")
        out[svc] = val
    return out


def step_state(cfg, ins, sargs):
    """`state`: the fingerprint of what an `up` of these services reads, and
    whether their long-running services are up. Prints one line."""
    reads, named, take, recipes, take_recipe = [], [], False, [], False
    for a in sargs:
        if take:
            reads.append(a)
            take = False
        elif take_recipe:
            recipes.append(a)
            take_recipe = False
        elif a == "--reads":
            take = True
        elif a == "--recipe":
            take_recipe = True
        elif a.startswith("-"):
            fail("state: unknown flag %s" % a, 2)
        else:
            named.append(a)
    if take:
        fail("state: --reads needs a path", 2)
    if take_recipe:
        fail("state: --recipe needs a make target", 2)
    services = cfg.get("services") or {}
    for n in named:
        if n not in services:
            fail("state: no service %s in this project" % n, 2)
    closure = sorted(closure_of(cfg, named, False))

    parts = {}
    for n in closure:
        parts["service " + n] = hashlib.sha256(json.dumps(services[n], sort_keys=True).encode()).hexdigest()
    shared = {k: cfg.get(k) for k in ("volumes", "networks", "secrets", "configs")}
    parts["definition shared"] = hashlib.sha256(json.dumps(shared, sort_keys=True).encode()).hexdigest()
    for target in recipes:
        parts.update(recipe_value(target))
    for path in reads:
        real = os.path.realpath(path)
        if not os.path.exists(real):
            fail("state: --reads %s is not there" % path)
        for rel, value in file_hashes(real, skip_docs=True):
            parts["file " + rel] = value
    # Every path of this checkout a service mounts, one-shots included: the
    # migrations a one-shot applies are read from here, not from an image.
    binds = set()
    for n in closure:
        for m in services[n].get("volumes") or []:
            if m.get("type") != "bind":
                continue
            real = os.path.realpath(m.get("source") or "")
            if (real == REPO or real.startswith(REPO + os.sep)) and os.path.exists(real):
                binds.add(real)
    for real in sorted(binds):
        for rel, value in file_hashes(real):
            parts["file " + rel] = value
    images = sorted({services[n].get("image") or "" for n in closure} - {""})
    for image in images:
        p = docker("image", "inspect", "-f", "{{.Id}}", image, check=False)
        parts["image " + image] = p.stdout.decode().strip() if p.returncode == 0 else "absent"
    cache = {}
    for svc in closure:
        for kind, ident, tgt in ins.get(svc, []):
            if kind == "volume":
                parts["volume %s:%s" % (svc, tgt)] = hash_volume(ident, cache)

    # One line an input, for update-step.sh to say which one changed.
    detail = os.environ.get("INNSEGL_STATE_DETAIL")
    if detail:
        os.makedirs(os.path.dirname(detail) or ".", exist_ok=True)
        with open(detail, "w") as f:
            for label in sorted(parts):
                f.write("%s %s\n" % (parts[label], label))

    project = cfg.get("name") or ""
    down, instances = [], {}
    for svc in closure:
        if not long_running(services[svc]):
            continue
        ids = docker("ps", "-a", "-q", "--filter", "label=com.docker.compose.project=" + project,
                     "--filter", "label=com.docker.compose.service=" + svc).stdout.decode().split()
        instances[svc] = ids[0] if ids else "none"
        if not ids:
            down.append(svc)
            continue
        st = json.loads(docker("inspect", "-f", "{{json .State}}", ids[0]).stdout or b"{}")
        health = (st.get("Health") or {}).get("Status")
        if not st.get("Running") or st.get("Restarting") or health not in (None, "healthy"):
            down.append(svc)
    for svc in down:
        say("%s is not up" % svc)
    # The long-running containers there are now: update-step.sh compares
    # them before and after a step to say whether the step replaced one.
    running = os.environ.get("INNSEGL_STATE_RUNNING")
    if running:
        os.makedirs(os.path.dirname(running) or ".", exist_ok=True)
        with open(running, "w") as f:
            for svc in sorted(instances):
                f.write("%s %s\n" % (svc, instances[svc]))
    print("%s %s" % (fingerprint(parts), "unsettled" if down else "settled"))
    return 0


def main(argv):
    if len(argv) == 2 and argv[0] == "recipe":
        print(fingerprint(recipe_value(argv[1])))
        return 0
    modes = [(argv.index(m), m) for m in ("up", "list", "state") if m in argv]
    if not modes:
        fail("usage: compose-up.py <compose args...> up|list|state [args...]", 2)
    i, mode = min(modes)
    gargs, uargs = argv[:i], argv[i + 1:]

    cfg = compose_config(gargs)
    cfg_all = compose_config(["--profile", "*", *gargs])
    ins = {s: v for s, v in inputs(cfg, cfg_all).items() if v}

    if mode == "state":
        return step_state(cfg, ins, uargs)

    if mode == "list":
        for svc in sorted(ins):
            print("%s %s" % (svc, var_for(svc)))
            for kind, ident, tgt in ins[svc]:
                print("  %s %s -> %s" % (kind, os.path.relpath(ident, REPO) if kind == "bind" else ident, tgt))
        return 0

    named, skip = [], False
    for a in uargs:
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            if a in VALUE_FLAGS:
                skip = True
            continue
        named.append(a)
    no_deps = "--no-deps" in uargs
    closure = closure_of(cfg, named, no_deps)

    env = dict(os.environ)
    held = current_labels(cfg)
    # Step 1: the writers first, everything else held where it is.
    w = writers(cfg, ins, closure)
    if w:
        e1 = dict(env)
        for svc in ins:
            e1[var_for(svc)] = held.get(svc, "")
        extra = [f for f in ("--no-build", "--no-deps") if f in uargs]
        say("rendering first: " + " ".join(w))
        p = subprocess.run(["docker", "compose", *gargs, "up", "-d", *extra, *w], env=e1)
        if p.returncode != 0:
            fail("bringing up %s exited %d" % (" ".join(w), p.returncode), p.returncode)
        project = cfg.get("name") or ""
        for svc in w:
            ids = docker("ps", "-a", "-q", "--filter", "label=com.docker.compose.project=" + project,
                         "--filter", "label=com.docker.compose.service=" + svc).stdout.decode().split()
            if not ids:
                fail("%s did not start" % svc)
            rc = docker("wait", ids[0]).stdout.decode().strip()
            if rc != "0":
                subprocess.run(["docker", "logs", "--tail", "30", ids[0]])
                fail("%s exited %s" % (svc, rc))

    # Step 2: hash what each service reads at start.
    cache = {}
    for svc, lst in sorted(ins.items()):
        h = hashlib.sha256()
        for kind, ident, tgt in lst:
            v = hash_volume(ident, cache) if kind == "volume" else hash_path(ident)
            h.update(("%s\0%s\0%s\n" % (kind, tgt, v)).encode())
        value = h.hexdigest()[:24]
        env[var_for(svc)] = value
        before = held.get(svc)
        if before is not None and before != value and svc in closure:
            say("%s: its start-read inputs changed; it is recreated" % svc)

    # Step 3: the up that was asked for.
    detached = any(a in ("-d", "--detach") for a in uargs) and "--wait" not in uargs
    if not detached:
        os.execvpe("docker", ["docker", "compose", *gargs, "up", *uargs], env)
    services = cfg.get("services") or {}
    watched = sorted(s for s in closure if s in services and long_running(services[s]))
    before = started(cfg, watched)
    p = subprocess.run(["docker", "compose", *gargs, "up", *uargs], env=env)
    if p.returncode != 0:
        return p.returncode

    # Step 4 (#573): wait for what the up started or replaced. Its clock
    # starts now, after compose has stopped every old container, however long
    # that took.
    after = started(cfg, watched)
    fresh = [s for s in watched if s in after and after[s] != before.get(s)]
    return wait_up(fresh, after, services)


def started(cfg, names):
    """{service: (container id, start time)} for each named service's
    container; a container started again has a new start time."""
    project = cfg.get("name") or ""
    out = {}
    for svc in names:
        ids = docker("ps", "-a", "-q", "--filter", "label=com.docker.compose.project=" + project,
                     "--filter", "label=com.docker.compose.service=" + svc).stdout.decode().split()
        if ids:
            st = docker("inspect", "-f", "{{.Id}} {{.State.StartedAt}}", ids[0]).stdout.decode().split()
            out[svc] = tuple(st)
    return out


WAIT_POLL = 1.0
# A service with no health check is up once it has run this long unrestarted.
STEADY_SECONDS = 5.0
# Restarts that say a service is failing on start, not merely restarting once.
CRASH_RESTARTS = 2


def wait_up(fresh, ids, services):
    """Wait until every service in fresh is healthy, or running and steady
    when it has no health check. 0 when all are; 1, naming the first that is
    not and showing its last log lines, when one fails or the time runs out."""
    if not fresh:
        return 0
    try:
        timeout = float(os.environ.get("INNSEGL_UP_WAIT_TIMEOUT") or 600)
    except ValueError:
        fail("INNSEGL_UP_WAIT_TIMEOUT is not a number of seconds", 2)
    say("waiting for %s (up to %ds)" % (" ".join(fresh), timeout))
    deadline = time.monotonic() + timeout
    base = {}
    steady = {}
    pending = list(fresh)
    while pending:
        for svc in list(pending):
            cid = ids[svc][0]
            p = docker("inspect", "-f", "{{json .State}}", cid, check=False)
            if p.returncode != 0:
                return failed(svc, cid, "its container is gone")
            st = json.loads(p.stdout or b"{}")
            restarts = int(docker("inspect", "-f", "{{.RestartCount}}", cid).stdout.decode().strip() or 0)
            base.setdefault(svc, restarts)
            health = (st.get("Health") or {}).get("Status")
            status = st.get("Status")
            policy = services[svc].get("restart") or ""
            if status == "exited" and st.get("ExitCode") == 0 and policy.startswith("on-failure"):
                say("%s: finished" % svc)
                pending.remove(svc)
            elif status in ("exited", "dead") or restarts - base[svc] >= CRASH_RESTARTS:
                return failed(svc, cid, "it stopped on start (%s, exit %s, restarted %d times)"
                              % (status, st.get("ExitCode"), restarts - base[svc]))
            elif health == "unhealthy":
                return failed(svc, cid, "its health check fails")
            elif health == "healthy":
                say("%s: healthy" % svc)
                pending.remove(svc)
            elif health is None and status == "running" and not st.get("Restarting"):
                first = steady.setdefault(svc, (time.monotonic(), restarts))
                if first[1] != restarts:
                    steady[svc] = (time.monotonic(), restarts)
                elif time.monotonic() - first[0] >= STEADY_SECONDS:
                    say("%s: running" % svc)
                    pending.remove(svc)
            else:
                steady.pop(svc, None)
        if pending and time.monotonic() >= deadline:
            return failed(pending[0], ids[pending[0]][0],
                          "not up after %ds (still %s)" % (timeout, " ".join(pending)))
        if pending:
            time.sleep(WAIT_POLL)
    return 0


def failed(svc, cid, why):
    say("FAIL: %s did not come up: %s. Its last log lines:" % (svc, why))
    sys.stderr.flush()
    subprocess.run(["docker", "logs", "--tail", "30", cid], stdout=sys.stderr, stderr=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
