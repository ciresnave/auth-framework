// SPDX-License-Identifier: MIT OR Apache-2.0
//! The README carries the ValtersIT listing badge where a reader (and the directory) sees it:
//! as its own line among the first 40 non-empty lines, outside any comment or `<details>` block.

const BADGE: &str = "[![Listed on ValtersIT IT Projects](https://www.valtersit.com/it-projects/badge.svg)](https://www.valtersit.com/it-projects/)";

fn badge_is_visible(readme: &str) -> bool {
    let (mut comment, mut details) = (false, false);
    for line in readme.lines().filter(|l| !l.trim().is_empty()).take(40) {
        if line == BADGE && !comment && !details {
            return true;
        }
        // The last opener or closer on a line decides what the next line is inside.
        let after = |open: &str, close: &str, was: bool| match (line.rfind(open), line.rfind(close))
        {
            (Some(o), Some(c)) => o > c,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => was,
        };
        comment = after("<!--", "-->", comment);
        details = after("<details", "</details>", details);
    }
    false
}

#[test]
fn the_readme_shows_the_listing_badge() {
    assert!(
        badge_is_visible(include_str!("../README.md")),
        "README.md must hold this exact line in its first 40 non-empty lines, visible:\n{BADGE}"
    );
}

#[test]
fn the_badge_check_refuses_hidden_late_or_altered_badges() {
    assert!(badge_is_visible(&format!("# T\r\n\r\n{BADGE}\r\n")));
    assert!(badge_is_visible(&format!("<!-- note -->\n{BADGE}\n")));
    assert!(!badge_is_visible(&format!("<!--\n{BADGE}\n-->\n")));
    assert!(!badge_is_visible(&format!(
        "<details>\n{BADGE}\n</details>\n"
    )));
    assert!(!badge_is_visible(&format!("{}{BADGE}\n", "x\n".repeat(40))));
    assert!(badge_is_visible(&format!("{}{BADGE}\n", "x\n".repeat(39))));
    assert!(!badge_is_visible(&format!("<sub>{BADGE}</sub>\n")));
}
