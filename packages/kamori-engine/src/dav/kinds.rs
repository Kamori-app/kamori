use crate::DavResourceKind;

impl DavResourceKind {
    /// Parses kind from URL scope segment.
    pub(crate) fn from_route_segment(segment: &str) -> Option<Self> {
        match segment {
            "carddav" | "contacts" | "contact" => Some(Self::Contact),
            "caldav" | "calendars" | "calendar" => Some(Self::Calendar),
            "notes" | "note" => Some(Self::Note),
            _ => None,
        }
    }

    /// Returns HTTP content type for GET responses.
    pub(crate) fn content_type(self) -> &'static str {
        match self {
            Self::Contact => "text/vcard; charset=utf-8",
            Self::Calendar => "text/calendar; charset=utf-8",
            Self::Note => "text/markdown; charset=utf-8",
        }
    }
}
