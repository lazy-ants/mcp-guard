const MAX_PATTERN = 200;

type Token = { kind: "literal"; char: string } | { kind: "any-char" } | { kind: "star" } | { kind: "globstar" };

/**
 * Small glob: `**` matches anything including `/`, `*` matches within one path segment,
 * `?` matches one character. Matching is a dynamic-programming walk, so the cost is
 * (pattern length x text length) whatever the pattern looks like; there is no regex to
 * backtrack catastrophically.
 */
export function compileGlob(pattern: string): Token[] {
  if (pattern.length > MAX_PATTERN) throw new Error(`Glob is longer than ${MAX_PATTERN} characters.`);
  const tokens: Token[] = [];
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i] as string;
    if (ch === "*") {
      if (pattern[i + 1] === "*") {
        while (pattern[i + 1] === "*") i++;
        if (pattern[i + 1] === "/") i++;
        if (tokens[tokens.length - 1]?.kind !== "globstar") tokens.push({ kind: "globstar" });
      } else {
        tokens.push({ kind: "star" });
      }
    } else if (ch === "?") {
      tokens.push({ kind: "any-char" });
    } else {
      tokens.push({ kind: "literal", char: ch });
    }
  }
  return tokens;
}

function matchTokens(tokens: Token[], text: string): boolean {
  // reach[j] is true when the tokens consumed so far can match text[0..j).
  let reach = new Array<boolean>(text.length + 1).fill(false);
  reach[0] = true;
  for (const token of tokens) {
    const next = new Array<boolean>(text.length + 1).fill(false);
    if (token.kind === "globstar" || token.kind === "star") {
      let open = false;
      for (let j = 0; j <= text.length; j++) {
        if (reach[j]) open = true;
        next[j] = open;
        if (token.kind === "star" && text[j] === "/") open = false;
      }
    } else {
      for (let j = 0; j < text.length; j++) {
        if (!reach[j]) continue;
        const ch = text[j] as string;
        if (token.kind === "any-char" ? ch !== "/" : ch === token.char) next[j + 1] = true;
      }
    }
    reach = next;
  }
  return reach[text.length] === true;
}

/** Matches a path against a glob. A glob without `/` is matched against the file name only. */
export function matchesGlob(pattern: string, path: string): boolean {
  const normal = path.replace(/\\/g, "/");
  const clean = pattern.replace(/^\.\//, "");
  const target = clean.includes("/") ? normal.replace(/^\.\//, "") : (normal.split("/").pop() ?? normal);
  return matchTokens(compileGlob(clean), target);
}
