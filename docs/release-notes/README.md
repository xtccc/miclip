# Release notes

Every release must provide a bilingual (English + 中文) release notes file at
`docs/release-notes/vX.Y.Z.md`. `scripts/release-notes.sh` reads this file when
building the GitHub Release body and fails if it is missing, so releases cannot
ship with English-only or Chinese-only notes.

Each file should include both an English section and a 中文 section, plus the
full changelog compare link.
