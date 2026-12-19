#!/usr/bin/env python3
import argparse, json, subprocess, pathlib

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True)
    args = ap.parse_args()
    meta = subprocess.check_output(["cargo","metadata","--format-version","1","--locked"], text=True)
    m = json.loads(meta)
    comps = []
    for p in m.get("packages", []):
        comps.append({"type":"library","name":p["name"],"version":p["version"],"purl":f"pkg:cargo/{p['name']}@{p['version']}"})
    doc = {"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":comps}
    pathlib.Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(args.output).write_text(json.dumps(doc, sort_keys=True, indent=2)+"\n")

if __name__ == "__main__":
    main()
