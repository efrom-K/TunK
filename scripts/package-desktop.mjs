// Package the supported local CLI only. No driver, runtime, dependency install,
// network calls, or system configuration changes are involved.
import { copyFile, mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { resolve, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const base = resolve(root, "build");
await mkdir(base, { recursive: true });
const target = await mkdtemp(join(base, "desktop-cli-"));
await copyFile(join(root, "scripts", "connect.mjs"), join(target, "connect.mjs"));
await copyFile(join(root, "LICENSE"), join(target, "LICENSE"));
await writeFile(join(target, "README.md"), `# TunK desktop CLI preview\n\nThis package contains the supported local CLI, not an installer or system-wide VPN. It requires Node.js and, for connection mode, an independently verified official Xray executable. No system proxy, DNS, routes, drivers or VPN settings are changed.\n\nCheck the format offline:\n\n\`\`\`\nnode connect.mjs --check-profile\n\`\`\`\n\nPaste a standard certificate-verified TLS profile in the private terminal input. Add --prompt to request the native masked dialog on macOS/Windows. A successful format check does not prove connectivity. Never paste the profile into command arguments, logs or issue trackers.\n\nFor authorized standard TLS service use, the included controller expects an absolute path to the separately supplied trusted Xray executable. See node connect.mjs --help. The local listener is not a system proxy and the supported client handles explicitly configured apps only. Stop the session from the terminal.\n\nOther security modes, unverified TLS and non-standard transports are unsupported. No iOS IPA or desktop GUI installer is provided.\n`);
console.log(target);
