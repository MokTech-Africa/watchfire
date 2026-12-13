use laravel::model::{create, model, update};
use laravel::time::Timestamp;
use serde_json::{Value, json};

/// How the admin panel looks, as whoever runs this server set it. One row,
/// written the first time someone saves the settings page.
#[model(table = "panel_settings")]
pub struct PanelSetting {
    pub id: i64,
    pub title: Option<String>,
    pub logo: String,
    pub navigation: String,
    pub pinned: bool,
    pub bar: String,
    pub mode: String,
    pub accent: Option<String>,
    pub tone: String,
    pub density: String,
    pub per_page: i32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// The logo uploaded for the panel. One row, kept apart from the settings
/// so that a page doesn't read an image to learn a colour.
#[model(table = "panel_logos")]
pub struct PanelLogo {
    pub id: i64,
    pub content_type: String,
    pub body: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl PanelLogo {
    pub async fn current() -> laravel::Result<Option<Self>> {
        Self::query().first().await
    }

    /// Keeps `body` (base64) as the one logo.
    pub async fn replace(content_type: &str, body: &str) -> laravel::Result<()> {
        match Self::current().await? {
            Some(mut logo) => {
                update!(logo { content_type, body }).await?;
            }
            None => {
                create!(PanelLogo { content_type, body }).await?;
            }
        }
        Ok(())
    }
}

/// The panel's look: what was saved, or how it comes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Panel {
    /// The line under the organization's name.
    pub title: String,
    /// `mark` for the panel's own, `organization` for the logo Certigniter
    /// sent, `upload` for the one uploaded here.
    pub logo: String,
    /// `top` or `side`.
    pub navigation: String,
    /// Whether the navigation stays in view while the page scrolls.
    pub pinned: bool,
    /// The navigation's colour: `light`, `dark` or `accent`.
    pub bar: String,
    /// `light`, `dark` or `system`.
    pub mode: String,
    /// The colour of the main buttons, as `#rrggbb`; none for Certigniter's umber.
    pub accent: Option<String>,
    /// The greys' tint: `umber`, `neutral`, `blue` or `sage`.
    pub tone: String,
    /// `comfortable` or `compact`.
    pub density: String,
    /// Rows a list shows at a time.
    pub per_page: u64,
    /// When the settings last changed, for the uploaded logo's address.
    pub saved_at: Option<Timestamp>,
}

impl Default for Panel {
    fn default() -> Self {
        Self {
            title: Self::TITLE.to_owned(),
            logo: "mark".to_owned(),
            navigation: "top".to_owned(),
            pinned: true,
            bar: "light".to_owned(),
            mode: "light".to_owned(),
            accent: None,
            tone: "umber".to_owned(),
            density: "comfortable".to_owned(),
            per_page: 50,
            saved_at: None,
        }
    }
}

impl Panel {
    const TITLE: &str = "Verification backup";

    pub async fn current() -> laravel::Result<Self> {
        let Some(saved) = PanelSetting::query().first().await? else {
            return Ok(Self::default());
        };
        Ok(Self {
            title: saved.title.unwrap_or_else(|| Self::TITLE.to_owned()),
            logo: saved.logo,
            navigation: saved.navigation,
            pinned: saved.pinned,
            bar: saved.bar,
            mode: saved.mode,
            accent: saved.accent,
            tone: saved.tone,
            density: saved.density,
            per_page: u64::try_from(saved.per_page).unwrap_or(50).max(1),
            saved_at: Some(saved.updated_at),
        })
    }

    pub async fn save(&self) -> laravel::Result<()> {
        let title = Some(self.title.trim()).filter(|title| !title.is_empty() && *title != Self::TITLE);
        let (logo, navigation, bar, mode) = (&self.logo, &self.navigation, &self.bar, &self.mode);
        let (accent, tone, density) = (self.accent.as_deref(), &self.tone, &self.density);
        let per_page = i32::try_from(self.per_page).unwrap_or(50);
        let pinned = self.pinned;
        match PanelSetting::query().first().await? {
            Some(mut saved) => {
                update!(saved {
                    title,
                    logo,
                    navigation,
                    pinned,
                    bar,
                    mode,
                    accent,
                    tone,
                    density,
                    per_page,
                    // The logo may have changed though nothing here did.
                    updated_at: laravel::now()
                })
                .await?;
            }
            None => {
                create!(PanelSetting {
                    title,
                    logo,
                    navigation,
                    pinned,
                    bar,
                    mode,
                    accent,
                    tone,
                    density,
                    per_page
                })
                .await?;
            }
        }
        Ok(())
    }

    /// The panel's look as the templates read it. `organization_logo` is
    /// where this server serves the logo Certigniter sent, if it sent one.
    #[must_use]
    pub fn shown(&self, organization_logo: Option<&str>) -> Value {
        let version = self.saved_at.map_or(0, Timestamp::as_second);
        let logo_url = match self.logo.as_str() {
            "upload" => Some(format!("/admin/logo?v={version}")),
            "organization" => organization_logo.map(str::to_owned),
            _ => None,
        };
        // On a dark page the accent is lifted two fifths of the way to
        // white, as a colour chosen for white paper would sink into it.
        let accent = self.accent.as_deref().and_then(channels);
        let lifted = accent.map(|accent| accent.map(|channel| channel + (255 - channel) / 5 * 2));
        json!({
            "title": self.title,
            "logo": self.logo,
            "logo_url": logo_url,
            "organization_logo": organization_logo,
            "version": version,
            "navigation": self.navigation,
            "pinned": if self.pinned { "yes" } else { "no" },
            "bar": self.bar,
            "mode": self.mode,
            "accent": accent.map(|_| self.accent.clone()),
            "accent_dark": lifted.map(hex),
            "on_accent": accent.map(on),
            "on_accent_dark": lifted.map(on),
            "tone": self.tone,
            "density": self.density,
            "per_page": self.per_page,
        })
    }
}

/// The red, green and blue of `#rrggbb`.
fn channels(colour: &str) -> Option<[u8; 3]> {
    let colour = colour.strip_prefix('#').filter(|colour| colour.len() == 6)?;
    let channel = |at: usize| u8::from_str_radix(colour.get(at..at + 2)?, 16).ok();
    Some([channel(0)?, channel(2)?, channel(4)?])
}

fn hex([red, green, blue]: [u8; 3]) -> String {
    format!("#{red:02x}{green:02x}{blue:02x}")
}

/// The colour text takes on `colour`: dark on a light one, white on a dark one.
fn on(colour: [u8; 3]) -> &'static str {
    let [red, green, blue] = colour.map(|channel| {
        let value = f64::from(channel) / 255.0;
        if value <= 0.040_45 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    });
    let luminance = 0.2126 * red + 0.7152 * green + 0.0722 * blue;
    // Past this, dark text contrasts more than white does.
    if luminance > 0.179 { "#171615" } else { "#ffffff" }
}
