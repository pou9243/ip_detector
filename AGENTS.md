# ip detector & notify — AGENTS.md

## [Immutable Rules: Agents MUST NOT modify or delete this section]
1. **Project Goal:** Develop a tool that can detect current host's ip and notify the administrator if it's changed.
2. **Security & Safety Boundaries:**
   - Agents MUST NOT directly modify the real host's ip configuration, firewall, or network configuration using `sudo`.
   - ip MUST NOT be exposed to public network or sent to unauthorized users.
   - Agents MUST NOT directly run the implemented program and send the actual ip information to someone without user consent.
   - If feature verification / implementation tests are needed, agents MUST use the dry run command to prevent any accidental ip leakage.
3. **Testable Design:** All features MUST be written to support dry run test.
4. **AGENTS.md Update Policy:**
   - Agents MAY propose updates ONLY to the `[Project Status]` section below.
   - Updates MUST ONLY be proposed upon completion of a feature milestone and ONLY when a new tech stack decision, directory change, new verification command, or recurring pitfall (OS/firewall issue) arises.
   - One-off work logs or completed to-do lists MUST NOT be recorded here, and the total file length MUST be kept within 150 lines.
5. **Communication Language Policy:**
   - Agents MUST communicate with the user in the language used by the user. All code, comments, documentation, and commit messages MUST be written in English.
6. **Branch Isolation Policy:**
   - Agents MUST NOT directly modify, commit to, or push to the main branch. All modifications and changes MUST be performed exclusively on the branch active in the current conversation session.

---

## [Project Status: Agent proposes updates upon milestone completion]
- **Selected Tech Stack:** TBD
- **Core Directory Structure:** TBD
- **Verification / Test Command:** TBD
- **Known Caveats / Design Decisions:** TBD
