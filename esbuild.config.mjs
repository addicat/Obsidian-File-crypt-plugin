import esbuild from "esbuild";
await esbuild.build({
  entryPoints: ["main.ts"], bundle: true, external: ["obsidian", "electron"],
  format: "cjs", target: "es2021", platform: "browser", minify: true, legalComments: "none",
  outfile: "main.js",
});
