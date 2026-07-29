import { access } from "node:fs/promises";
import path from "node:path";

const requiredArtifacts = [
  path.resolve("dist-electron", "main.js"),
  path.resolve("dist-electron", "preload.cjs")
];

await Promise.all(requiredArtifacts.map((artifact) => access(artifact)));
