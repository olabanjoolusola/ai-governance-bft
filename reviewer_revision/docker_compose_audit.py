"""Audit container metadata from an explicitly named validation project."""

import argparse
import json
import subprocess
from pathlib import Path

VALIDATORS = ("federal", "state", "industry", "responsible-ai")


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


SERVICES = [f"{name}-validator" for name in VALIDATORS] + ["coordinator", "witness"]
MOUNTS = {**{f"{name}-validator": f"validators/{name}" for name in VALIDATORS}, "coordinator": "issuer", "witness": "witness"}


def command(*args):
    return subprocess.check_output(args, text=True, timeout=40).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--compose-file", required=True)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--label", required=True)
    args = parser.parse_args()
    prefix = ["docker", "compose", "-p", args.project, "-f", args.compose_file]
    trust = json.loads((args.runtime / "public/trust.json").read_bytes())
    rows = []
    checks = []

    def check(name, passed, details):
        checks.append({"name": name, "passed": bool(passed), "observed": details})
        print(f"{'PASS' if passed else 'FAIL'} {name}: {json.dumps(details)}", flush=True)

    for service in SERVICES:
        container = command(*prefix, "ps", "-q", service)
        if not container or "\n" in container:
            check(f"{service}: one running service container", False, {"count": len(container.splitlines())})
            continue
        data = json.loads(command("docker", "inspect", container))[0]
        mounts = [{"source": mount["Source"], "destination": mount["Destination"], "rw": mount["RW"], "type": mount["Type"]} for mount in data["Mounts"]]
        networks = data["NetworkSettings"]["Networks"]
        public = next((m for m in mounts if m["destination"] == "/public"), None)
        runtime = next((m for m in mounts if m["destination"] == "/runtime"), None)
        ports = data["NetworkSettings"]["Ports"] or {}
        bound = [p for entries in ports.values() if entries for p in entries]
        expected_port = {"coordinator": "8180", "witness": "8181"}.get(service)
        host_ok = (len(bound) == 1 and bound[0]["HostIp"] == "127.0.0.1" and bound[0]["HostPort"] == expected_port) if expected_port else not bound
        healthy = data["State"]["Running"] and (data["State"].get("Health") or {}).get("Status") == "healthy"
        project_ok = data["Config"]["Labels"].get("com.docker.compose.project") == args.project and data["Config"]["Labels"].get("com.docker.compose.service") == service
        # The daemon on macOS can report a translated host path, so match
        # the validated isolated runtime's directory suffix.
        runtime_suffix = "/.review-runtime/" + MOUNTS[service]
        mount_ok = len(mounts) == 2 and public and runtime and public["type"] == runtime["type"] == "bind" and not public["rw"] and runtime["rw"] and public["source"].endswith("/.review-runtime/public") and runtime["source"].endswith(runtime_suffix)
        row = {"service": service, "container_id": data["Id"], "pid": data["State"]["Pid"], "health": (data["State"].get("Health") or {}).get("Status"), "networks": {name: value["IPAddress"] for name, value in networks.items()}, "mounts": mounts, "ports": ports, "image_id": data["Image"], "project": data["Config"]["Labels"].get("com.docker.compose.project")}
        # Keep machine details useful but do not publish the user's absolute
        # home path or inspect dump (which could include unrelated secrets).
        for mount in row["mounts"]:
            if "/.review-runtime/" in mount["source"]:
                mount["source"] = ".review-runtime/" + mount["source"].split("/.review-runtime/", 1)[1]
            else:
                mount["source"] = "[unexpected mount path withheld]"
        rows.append(row)
        check(f"{args.label}: {service} isolated, healthy and correctly mounted", healthy and project_ok and mount_ok and host_ok and len(networks) == 1 and set(networks) == {args.project + "_review-network"}, {"healthy": bool(healthy), "expected_project": project_ok, "expected_mounts": bool(mount_ok), "expected_ports": host_ok, "networks": list(networks)})
    ids = [row["container_id"] for row in rows]
    pids = [row["pid"] for row in rows]
    addresses = [address for row in rows for address in row["networks"].values()]
    check("Six distinct service identities at the container and network levels", len(ids) == len(set(ids)) == len(pids) == len(set(pids)) == len(addresses) == len(set(addresses)) == 6 and all(pids) and all(addresses), {"containers": len(set(ids)), "processes": len(set(pids)), "addresses": len(set(addresses))})
    key_ids = [trust["issuer"]["key_id"], trust["witness"]["key_id"], *[entry["key_id"] for entry in trust["validators"].values()]]
    check("Six distinct provisioned signing identities", len(set(key_ids)) == 6, {"distinct_keys": len(set(key_ids))})
    write_json(args.output / "container_inventory" / f"{args.label}.json", rows)
    write_json(args.output / "checks" / f"container-{args.label}.json", checks)
    return int(not all(row["passed"] for row in checks))


if __name__ == "__main__":
    raise SystemExit(main())
