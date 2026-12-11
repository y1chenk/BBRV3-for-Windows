use windows::Win32::Graphics::Direct2D::Common::D2D1_COLOR_F;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ThemeMode {
    #[default]
    System,
    Dark,
    Light,
}

impl ThemeMode {
    #[must_use]
    pub const fn cycle(self) -> Self {
        match self {
            Self::System => Self::Dark,
            Self::Dark => Self::Light,
            Self::Light => Self::System,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Rgba {
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

impl Rgba {
    #[must_use]
    pub const fn hex(rgb: u32) -> Self {
        Self::hex_alpha(rgb, 1.0)
    }

    #[must_use]
    pub const fn hex_alpha(rgb: u32, a: f32) -> Self {
        let r = ((rgb >> 16) & 0xFF) as f32 / 255.0;
        let g = ((rgb >> 8) & 0xFF) as f32 / 255.0;
        let b = (rgb & 0xFF) as f32 / 255.0;
        Self { r, g, b, a }
    }

    #[must_use]
    pub const fn to_d2d(self) -> D2D1_COLOR_F {
        D2D1_COLOR_F {
            r: self.r,
            g: self.g,
            b: self.b,
            a: self.a,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub is_dark: bool,
    pub bg: Rgba,
    pub sidebar: Rgba,
    pub surface: Rgba,
    pub surface_alt: Rgba,
    pub border: Rgba,
    pub accent: Rgba,
    pub accent_tint: Rgba,
    pub rx_line: Rgba,
    pub text_primary: Rgba,
    pub text_secondary: Rgba,
    pub success: Rgba,
    pub success_bg: Rgba,
    pub warn: Rgba,
    pub warn_bg: Rgba,
    pub error: Rgba,
    pub error_bg: Rgba,
    pub focus_ring: Rgba,
}

impl Palette {
    /// Professional industrial dark baseline aligned with Spec 4.1 and reference mockup.
    #[must_use]
    pub const fn dark() -> Self {
        Self {
            is_dark: true,
            bg: Rgba::hex(0x14191E),
            sidebar: Rgba::hex(0x10151A),
            surface: Rgba::hex(0x20262D),
            surface_alt: Rgba::hex(0x1A2026),
            border: Rgba::hex(0x333D46),
            accent: Rgba::hex(0x22D3DF),
            accent_tint: Rgba::hex_alpha(0x22D3DF, 0.14),
            rx_line: Rgba::hex(0x4ADE80),
            text_primary: Rgba::hex(0xE5E7EB),
            text_secondary: Rgba::hex(0x9BA8B4),
            success: Rgba::hex(0x4ADE80),
            success_bg: Rgba::hex_alpha(0x22C55E, 0.18),
            warn: Rgba::hex(0xF59E0B),
            warn_bg: Rgba::hex_alpha(0xF59E0B, 0.18),
            error: Rgba::hex(0xEF4444),
            error_bg: Rgba::hex_alpha(0xEF4444, 0.18),
            focus_ring: Rgba::hex(0x38BDF8),
        }
    }

    /// High-contrast light industrial palette preserving identical visual hierarchy.
    #[must_use]
    pub const fn light() -> Self {
        Self {
            is_dark: false,
            bg: Rgba::hex(0xF1F5F9),
            sidebar: Rgba::hex(0xE2E8F0),
            surface: Rgba::hex(0xFFFFFF),
            surface_alt: Rgba::hex(0xF8FAFC),
            border: Rgba::hex(0xCBD5E1),
            accent: Rgba::hex(0x0891B2),
            accent_tint: Rgba::hex_alpha(0x0891B2, 0.12),
            rx_line: Rgba::hex(0x16A34A),
            text_primary: Rgba::hex(0x0F172A),
            text_secondary: Rgba::hex(0x475569),
            success: Rgba::hex(0x15803D),
            success_bg: Rgba::hex_alpha(0x16A34A, 0.14),
            warn: Rgba::hex(0xB45309),
            warn_bg: Rgba::hex_alpha(0xD97706, 0.14),
            error: Rgba::hex(0xB91C1C),
            error_bg: Rgba::hex_alpha(0xDC2626, 0.14),
            focus_ring: Rgba::hex(0x0284C7),
        }
    }

    #[must_use]
    pub fn resolve(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self::dark(),
            ThemeMode::Light => Self::light(),
            ThemeMode::System => {
                if system_prefers_dark() {
                    Self::dark()
                } else {
                    Self::light()
                }
            }
        }
    }
}

#[must_use]
pub fn system_prefers_dark() -> bool {
    use windows::{
        Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW},
        core::w,
    };
    let mut value = 0u32;
    let mut size = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
    // SAFETY: `value` buffer matches `size` (4 bytes) and registry subkey/value are static UTF-16 literals.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut value).cast()),
            Some(&raw mut size),
        )
    };
    if status.0 != 0 {
        return true;
    }
    value == 0
}
