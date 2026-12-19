Security Policy
Supported versions
Version	Supported
1.x (latest)	Yes
Reporting a vulnerability

If you find a security issue in Shodan Recon itself (for example, unsafe handling of the API key, command or path injection through arguments, or unsafe file output), please do not open a public issue.

Report it privately instead:

Use GitHub's Report a vulnerability button under the repository's Security tab (private vulnerability reporting), or
Message the maintainer, Rishu Rana, on X (@Rishurana2867) or LinkedIn (rishurana2867) and ask for a private channel.

Please include the version, steps to reproduce, and the impact you see. You can expect an acknowledgement within a few days and a fix or mitigation plan as soon as practical.

Handling your Shodan API key
Keep your key in the SHODAN_API_KEY environment variable rather than typing it with -k, since command-line arguments can end up in shell history and process lists.
Never commit your key or the output folder to Git (.gitignore already excludes shodan_recon_output/ and .env).
If a key leaks, regenerate it from your Shodan account page.
Responsible use

This tool queries Shodan's already-indexed data and does not scan targets itself, but its output should still be treated as sensitive. Use it only on assets you own or are authorized to test, follow each program's scope and disclosure rules, and report findings to the affected organization instead of publishing them.
