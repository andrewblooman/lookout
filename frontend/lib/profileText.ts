export function cleanProfile(text: string) {
  return text
    .replace(/\[([^\]]+)\]\(https?:\/\/[^)]+\)/g, "$1")
    .replace(/\s*\(Citation:\s*[^)]+\)/gi, "")
    .replace(/\s+([.,])/g, "$1")
    .trim();
}
