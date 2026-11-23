//! Defensive metadata from a complete CISA KEV catalog response.

use super::super::model::*;
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, NaiveDate};
use serde::Deserialize;
use std::collections::HashSet;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Catalog {
    catalog_version: String,
    date_released: String,
    count: usize,
    vulnerabilities: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    #[serde(rename = "cveID")]
    cve_id: String,
    vendor_project: String,
    product: String,
    vulnerability_name: String,
    date_added: String,
    due_date: String,
    required_action: String,
}

pub(crate) fn parse(body: &[u8]) -> Result<Vec<Record>> {
    let catalog: Catalog = serde_json::from_slice(body).context("invalid KEV catalog JSON")?;
    // An empty response must not replace the previous complete snapshot.
    ensure!(
        catalog.count != 0 && catalog.count == catalog.vulnerabilities.len(),
        "invalid KEV catalog count"
    );
    let version =
        clean_text(&catalog.catalog_version, 128).context("invalid KEV catalog version")?;
    let released = DateTime::parse_from_rfc3339(&catalog.date_released)
        .context("invalid KEV release date")?
        .to_utc();
    let mut ids = HashSet::with_capacity(catalog.count);
    let mut records = Vec::with_capacity(catalog.count);

    for entry in catalog.vulnerabilities {
        let id = normalize_cve(&entry.cve_id).context("invalid KEV CVE identifier")?;
        ensure!(ids.insert(id.clone()), "duplicate KEV CVE identifier");
        let title = clean_text(&entry.vulnerability_name, 512).context("invalid KEV title")?;
        let vendor = clean_text(&entry.vendor_project, 512).context("invalid KEV vendor")?;
        let product = clean_text(&entry.product, 512).context("invalid KEV product")?;
        let date_added = catalog_date(&entry.date_added).context("invalid KEV date added")?;
        let due_date = catalog_date(&entry.due_date).context("invalid KEV due date")?;
        let required_action =
            clean_text(&entry.required_action, 4096).context("invalid KEV required action")?;

        let mut record = Record::new(Source::Kev, id);
        record.title = Some(title);
        record.publisher = Some("CISA".into());
        record.modified = Some(released);
        record.affected.push(Affected {
            product: Product::Named {
                vendor: Some(vendor.clone()),
                product: product.clone(),
            },
            versions: VersionData::default(),
            service_candidate: false,
        });
        record.kev = Some(KevEntry {
            catalog_version: version.clone(),
            vendor,
            product,
            date_added,
            due_date,
            required_action,
        });
        records.push(record);
    }
    Ok(records)
}

fn catalog_date(value: &str) -> Option<NaiveDate> {
    let date = NaiveDate::parse_from_str(value, "%Y-%m-%d").ok()?;
    // chrono also accepts unpadded dates and signed years for this format.
    (value.len() == 10 && date.to_string() == value).then_some(date)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    // Synthetic metadata to exercise the response format; not a bundled feed.
    fn fixture() -> Value {
        json!({
            "catalogVersion": "2099.01.03",
            "dateReleased": "2099-01-03T14:00:00.500Z",
            "count": 1,
            "vulnerabilities": [{
                "cveID": "cve-2099-0001",
                "vendorProject": "Example Project",
                "product": "Example Server",
                "vulnerabilityName": "Example Server security update",
                "dateAdded": "2099-01-03",
                "dueDate": "2099-01-24",
                "requiredAction": "Apply the update from the vendor.",
                "notes": "https://notes.example.invalid/unmapped",
                "shortDescription": "This synthetic description is not stored."
            }]
        })
    }

    #[test]
    fn maps_catalog_and_required_remediation_without_notes() {
        let records = parse(&serde_json::to_vec(&fixture()).unwrap()).unwrap();
        let [record] = records.as_slice() else {
            panic!("expected a single record")
        };
        assert_eq!(record.id, "CVE-2099-0001");
        assert_eq!(record.cves, ["CVE-2099-0001"]);
        assert_eq!(record.publisher.as_deref(), Some("CISA"));
        assert_eq!(
            record.title.as_deref(),
            Some("Example Server security update")
        );
        assert_eq!(record.modified, parse_date("2099-01-03T14:00:00.500Z"));
        assert!(record.references.is_empty());
        let [affected] = record.affected.as_slice() else {
            panic!("expected a single product")
        };
        assert!(!affected.service_candidate);
        assert!(
            matches!(&affected.product, Product::Named { vendor: Some(v), product } if v == "Example Project" && product == "Example Server")
        );
        let kev = record.kev.as_ref().unwrap();
        assert_eq!(kev.catalog_version, "2099.01.03");
        assert_eq!(kev.vendor, "Example Project");
        assert_eq!(kev.product, "Example Server");
        assert_eq!(kev.date_added.to_string(), "2099-01-03");
        assert_eq!(kev.due_date.to_string(), "2099-01-24");
        assert_eq!(kev.required_action, "Apply the update from the vendor.");
        assert!(!serde_json::to_string(record).unwrap().contains("unmapped"));
    }

    #[test]
    fn rejects_incomplete_empty_and_duplicate_catalogs() {
        let mut body = fixture();
        body["count"] = json!(2);
        assert!(parse(&serde_json::to_vec(&body).unwrap()).is_err());
        let mut duplicate = body["vulnerabilities"][0].clone();
        duplicate["cveID"] = json!("CVE-2099-0001");
        body["vulnerabilities"]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        assert!(parse(&serde_json::to_vec(&body).unwrap()).is_err());
        body["count"] = json!(0);
        body["vulnerabilities"] = json!([]);
        assert!(parse(&serde_json::to_vec(&body).unwrap()).is_err());
    }

    #[test]
    fn rejects_invalid_required_metadata() {
        for (key, invalid) in [
            ("cveID", "CVE-2099-0000"),
            ("vendorProject", " "),
            ("product", ""),
            ("vulnerabilityName", ""),
            ("dateAdded", "2099-02-29"),
            ("dueDate", "2099-1-24"),
            ("requiredAction", "\n\t"),
        ] {
            let mut body = fixture();
            body["vulnerabilities"][0][key] = json!(invalid);
            assert!(parse(&serde_json::to_vec(&body).unwrap()).is_err(), "{key}");
        }
        let mut body = fixture();
        body["dateReleased"] = json!("2099-01-03");
        assert!(parse(&serde_json::to_vec(&body).unwrap()).is_err());
    }
}
