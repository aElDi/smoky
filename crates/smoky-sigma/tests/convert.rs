//! Фикстуры конвертера из Chainsaw (tests/convert): результат должен совпасть.

use serde_yaml::Value as Yaml;

fn expected(text: &str) -> Vec<Yaml> {
    text.split("---")
        .filter(|p| !p.trim().is_empty())
        .map(|p| serde_yaml::from_str(p).unwrap())
        .collect()
}

#[test]
fn sigma_simple() {
    let got = smoky_sigma::convert::convert(include_str!("convert/sigma_simple.yml")).unwrap();
    assert_eq!(
        got,
        expected(include_str!("convert/sigma_simple_output.yml"))
    );
}

#[test]
fn sigma_collection() {
    let got = smoky_sigma::convert::convert(include_str!("convert/sigma_collection.yml")).unwrap();
    assert_eq!(
        got,
        expected(include_str!("convert/sigma_collection_output.yml"))
    );
}
