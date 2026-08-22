use anyhow::{Context, Result, bail};
use arboard::Clipboard;
use image::{ImageBuffer, Rgba};
use std::fs;
use std::path::{Component, Path};

use crate::finding::{find_finding_path, slugify, validate_id};
use crate::project::Project;

#[derive(Debug, Clone, Copy)]
struct RedactRect {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

// A bad spec is an error, never a silently defaulted rectangle.
fn parse_rect(spec: &str) -> Result<RedactRect> {
    let parts: Vec<&str> = spec.split(',').map(str::trim).collect();
    if parts.len() != 4 {
        bail!("invalid --redact-rect '{spec}': expected exactly 'x,y,width,height'");
    }

    let x: i32 = parts[0]
        .parse()
        .with_context(|| format!("invalid x in --redact-rect '{spec}'"))?;
    let y: i32 = parts[1]
        .parse()
        .with_context(|| format!("invalid y in --redact-rect '{spec}'"))?;
    let width: u32 = parts[2]
        .parse()
        .with_context(|| format!("invalid width in --redact-rect '{spec}'"))?;
    let height: u32 = parts[3]
        .parse()
        .with_context(|| format!("invalid height in --redact-rect '{spec}'"))?;

    if width == 0 || height == 0 {
        bail!("invalid --redact-rect '{spec}': width and height must be greater than zero");
    }

    Ok(RedactRect {
        x,
        y,
        width,
        height,
    })
}

#[derive(Debug, Clone, Copy)]
struct ClippedRect {
    left: u32,
    top: u32,
    right: u32,
    bottom: u32,
}

// Entirely outside the image is an error.
fn clip_rect(rect: RedactRect, image_width: u32, image_height: u32) -> Result<ClippedRect> {
    let left = rect.x.max(0);
    let top = rect.y.max(0);

    let right = (rect.x as i64) + (rect.width as i64);
    let bottom = (rect.y as i64) + (rect.height as i64);

    let right = right.min(image_width as i64);
    let bottom = bottom.min(image_height as i64);

    if right <= left as i64 || bottom <= top as i64 {
        bail!(
            "redaction rectangle {},{},{},{} lies outside the {}x{} screenshot",
            rect.x,
            rect.y,
            rect.width,
            rect.height,
            image_width,
            image_height
        );
    }

    Ok(ClippedRect {
        left: left as u32,
        top: top as u32,
        right: right as u32,
        bottom: bottom as u32,
    })
}

fn fill_rect(image: &mut ImageBuffer<Rgba<u8>, Vec<u8>>, rect: ClippedRect, color: Rgba<u8>) {
    for y in rect.top..rect.bottom {
        for x in rect.left..rect.right {
            image.put_pixel(x, y, color);
        }
    }
}

fn relative_link(from_dir: &Path, target: &Path) -> String {
    let from: Vec<Component<'_>> = from_dir.components().collect();
    let to: Vec<Component<'_>> = target.components().collect();

    let mut shared = 0usize;
    while shared < from.len() && shared < to.len() && from[shared] == to[shared] {
        shared += 1;
    }

    let mut parts: Vec<String> = Vec::new();
    for _ in shared..from.len() {
        parts.push("..".to_string());
    }
    for component in &to[shared..] {
        parts.push(component.as_os_str().to_string_lossy().to_string());
    }

    parts.join("/")
}

// Returns `false` when that exact link is already present.
fn append_to_finding(path: &Path, snippet: &str) -> Result<bool> {
    let content =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;

    if content.contains(snippet) {
        return Ok(false);
    }

    let updated = match content.find("\n## Recommendations") {
        Some(index) => {
            let (before, after) = content.split_at(index);
            format!(
                "{}\n\n{}\n\n{}",
                before.trim_end(),
                snippet,
                after.trim_start_matches('\n')
            )
        }
        None => {
            let mut updated = content.trim_end().to_string();
            updated.push_str("\n\n");
            updated.push_str(snippet);
            updated.push('\n');
            updated
        }
    };

    fs::write(path, updated).with_context(|| format!("failed to write {}", path.display()))?;
    Ok(true)
}

pub fn paste_screenshot(
    project: &Project,
    id: &str,
    name: &str,
    redact_rects: &[String],
    edit_gui: bool,
    append: bool,
) -> Result<()> {
    validate_id(id)?;

    let name = slugify(name);

    let mut clipboard = Clipboard::new().context("failed to access the clipboard")?;
    let image_data = clipboard
        .get_image()
        .context("no image found on the clipboard")?;

    let width: u32 = image_data
        .width
        .try_into()
        .context("clipboard image width does not fit in u32")?;
    let height: u32 = image_data
        .height
        .try_into()
        .context("clipboard image height does not fit in u32")?;

    let mut buffer: ImageBuffer<Rgba<u8>, Vec<u8>> =
        ImageBuffer::from_raw(width, height, image_data.bytes.into_owned())
            .context("failed to decode the clipboard image")?;

    // Parse all first: a bad third spec must not half-redact the image.
    let mut rects: Vec<ClippedRect> = Vec::with_capacity(redact_rects.len());
    for spec in redact_rects {
        rects.push(clip_rect(parse_rect(spec)?, width, height)?);
    }

    let black = Rgba([0u8, 0u8, 0u8, 255u8]);
    for rect in &rects {
        fill_rect(&mut buffer, *rect, black);
    }

    let assets_dir = project.assets_dir().join(id);
    fs::create_dir_all(&assets_dir).context("failed to create the assets directory")?;

    let file_name = format!("{name}.png");
    let file_path = assets_dir.join(&file_name);

    buffer
        .save_with_format(&file_path, image::ImageFormat::Png)
        .with_context(|| format!("failed to save {}", project.display_path(&file_path)))?;

    if !rects.is_empty() {
        println!("[+] Redacted {} region(s)", rects.len());
    }
    println!("[+] Saved    {}", project.display_path(&file_path));

    let alt = name.replace('-', " ");

    if append {
        let finding_path = find_finding_path(project, id)?;
        let finding_dir = finding_path.parent().unwrap_or(project.root.as_path());
        let link = relative_link(finding_dir, &file_path);
        let snippet = format!("![{alt}]({link})");
        if append_to_finding(&finding_path, &snippet)? {
            println!("[+] Appended to {}", project.display_path(&finding_path));
        } else {
            println!(
                "[=] Already linked in {}",
                project.display_path(&finding_path)
            );
        }
    } else {
        let finding_dir = project.findings_dir();
        let link = relative_link(&finding_dir, &file_path);
        println!("\n[+] Markdown snippet (or re-run with --append):");
        println!("![{alt}]({link})");
    }

    if edit_gui {
        open::that(&file_path).context("failed to open the image in the system editor")?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn rect_parsing_is_strict() {
        assert!(parse_rect("10,20,30,40").is_ok());
        assert!(parse_rect(" 10 , 20 , 30 , 40 ").is_ok());
        assert!(parse_rect("10,20,30").is_err());
        assert!(parse_rect("10,20,30,40,50").is_err());
        assert!(parse_rect("10,20,abc,40").is_err());
        assert!(parse_rect("10,20,0,40").is_err());
        assert!(parse_rect("").is_err());
    }

    #[test]
    fn rect_clipping_rejects_fully_outside_rectangles() {
        assert!(clip_rect(parse_rect("10,10,20,20").unwrap(), 100, 100).is_ok());
        assert!(clip_rect(parse_rect("90,90,50,50").unwrap(), 100, 100).is_ok());
        assert!(clip_rect(parse_rect("200,200,10,10").unwrap(), 100, 100).is_err());
    }

    #[test]
    fn appending_the_same_screenshot_twice_does_not_duplicate_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("WEB-001-x.md");
        fs::write(
            &path,
            "---\nid: WEB-001\n---\n\n## Steps\n\n1. do it\n\n## Recommendations\n\nfix it\n",
        )
        .unwrap();

        let snippet = "![proof](../assets/WEB-001/proof.png)";

        assert!(append_to_finding(&path, snippet).unwrap());
        let once = fs::read_to_string(&path).unwrap();
        assert_eq!(once.matches(snippet).count(), 1);
        assert!(once.find(snippet).unwrap() < once.find("## Recommendations").unwrap());

        assert!(!append_to_finding(&path, snippet).unwrap());
        let twice = fs::read_to_string(&path).unwrap();
        assert_eq!(twice, once);
    }

    #[test]
    fn relative_links_use_forward_slashes() {
        let from = PathBuf::from("/project/findings");
        let target = PathBuf::from("/project/assets/WEB-001/login.png");
        assert_eq!(relative_link(&from, &target), "../assets/WEB-001/login.png");
    }
}
