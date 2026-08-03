use anyhow::{Context, Result};
use arboard::Clipboard;
use image::{ImageBuffer, Rgba};
use imageproc::drawing::draw_filled_rect_mut;
use imageproc::rect::Rect;
use std::fs;
use std::path::Path;

pub fn paste_screenshot(id: &str, name: &str, redact_rect: Option<String>, edit_gui: bool) -> Result<()> {
    let mut clipboard = Clipboard::new().context("Failed to initialize clipboard")?;
    let image_data = clipboard.get_image().context("No image found in the clipboard")?;

    let width: u32 = image_data.width.try_into()?;
    let height: u32 = image_data.height.try_into()?;

    let mut image_buffer: ImageBuffer<Rgba<u8>, Vec<u8>> =
        ImageBuffer::from_raw(width, height, image_data.bytes.into_owned())
            .context("Failed to construct image buffer")?;

    // Apply programmatic redaction if requested
    if let Some(rect_str) = redact_rect {
        let parts: Vec<&str> = rect_str.split(',').collect();
        if parts.len() == 4 {
            let x: i32 = parts[0].parse().unwrap_or(0);
            let y: i32 = parts[1].parse().unwrap_or(0);
            let w: u32 = parts[2].parse().unwrap_or(50);
            let h: u32 = parts[3].parse().unwrap_or(50);
            
            let red = Rgba([255, 0, 0, 255]); // Solid red color
            draw_filled_rect_mut(&mut image_buffer, Rect::at(x, y).of_size(w, h), red);
            println!("[*] Applied red redaction box at x:{}, y:{}, w:{}, h:{}", x, y, w, h);
        } else {
            println!("[*]  Invalid redact format. Use x,y,width,height. Skipping redaction.");
        }
    }

    let assets_dir = Path::new("assets").join(id);
    if !assets_dir.exists() {
        fs::create_dir_all(&assets_dir).context("Failed to create assets directory")?;
    }

    let file_name = format!("{}.png", name);
    let file_path = assets_dir.join(&file_name);

    image_buffer.save_with_format(&file_path, image::ImageFormat::Png)?;

    // Open in GUI editor if requested
    if edit_gui {
        println!("[+] Opening image in your default system editor...");
        // This will block until the application is opened, but usually doesn't wait for close
        // It relies on the user hitting Ctrl+S in their editor.
        open::that(&file_path).context("Failed to open the image in GUI editor")?;
    }

    println!("[+] Screenshot saved successfully!");
    println!("[+] Path: {}", file_path.display());
    
    let markdown_path = format!("../assets/{}/{}", id, file_name);
    println!("\n[+] Markdown snippet:");
    println!("![{}]({})", name.replace("-", " "), markdown_path);

    Ok(())
}
