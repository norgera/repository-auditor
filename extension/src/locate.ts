// Turns a finding's location into a 0-based line number in the file's text. Pure, so it is unit tested without VS Code.
// Scanners report three kinds of location: "line N" (S2, S3, S4), a key path like "service.tls.enabled" (S1),
// and "package@version" (S5). Anything else, such as "file", opens at the top.

/** Follows a dotted key path through indented YAML or JSON and returns the line of the deepest key found. */
function keyPathLine(lines: string[], keyPath: string): number {
  let from = 0, indent = -1, found = 0;
  for (const key of keyPath.split(".")) {
    const pattern = new RegExp(`^(\\s*)(?:- )?["']?${key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["']?\\s*:`);
    let hit = -1;
    for (let i = from; i < lines.length; i++) {
      const m = pattern.exec(lines[i]);
      const lead = lines[i].search(/\S/);
      if (lead !== -1 && lead <= indent && i > from) {
        break; // left the parent block
      }
      if (m && m[1].length > indent) {
        hit = i;
        indent = m[1].length;
        break;
      }
    }
    if (hit === -1) {
      return found;
    }
    found = hit;
    from = hit + 1;
  }
  return found;
}

/** Line that declares a dependency: requirements-style "name==", lockfile "node_modules/name", or any mention of it. */
function packageLine(lines: string[], pkg: string): number {
  const name = pkg.slice(0, pkg.lastIndexOf("@") > 0 ? pkg.lastIndexOf("@") : pkg.length).toLowerCase();
  const esc = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const tries = [new RegExp(`^\\s*${esc}\\s*(?:[=<>!~\\[;]|$)`, "i"), new RegExp(`node_modules/${esc}"`, "i"), new RegExp(`["']${esc}["']`, "i"), new RegExp(`\\b${esc}\\b`, "i")];
  for (const re of tries) {
    const i = lines.findIndex((l) => re.test(l));
    if (i !== -1) {
      return i;
    }
  }
  return 0;
}

export function findLine(text: string, location: string): number {
  const lines = text.split(/\r?\n/);
  const clamp = (n: number) => Math.max(0, Math.min(n, lines.length - 1));
  const m = /^line (\d+)/.exec(location);
  if (m) {
    return clamp(Number(m[1]) - 1);
  }
  if (/^[^\s@]+@[^\s@]+$/.test(location) || /^@[^\s@]+\/[^\s@]+@[^\s@]+$/.test(location)) {
    return packageLine(lines, location);
  }
  if (/^[\w$-]+(\.[\w$-]+)*$/.test(location) && location !== "file") {
    return keyPathLine(lines, location);
  }
  return 0;
}
