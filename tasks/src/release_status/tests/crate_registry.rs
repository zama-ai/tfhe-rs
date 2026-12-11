use super::super::Error;
use super::super::crate_registry::{index_path, parse_response};
use super::testing::versions;

const URL: &str = "https://index.crates.io/tf/he/tfhe";

#[test]
fn index_path_follows_the_length_of_the_name() {
    assert_eq!(index_path("a").unwrap(), "1/a");
    assert_eq!(index_path("cc").unwrap(), "2/cc");
    assert_eq!(index_path("syn").unwrap(), "3/s/syn");
    assert_eq!(index_path("tfhe").unwrap(), "tf/he/tfhe");
    assert_eq!(index_path("tfhe-zk-pok").unwrap(), "tf/he/tfhe-zk-pok");
    assert_eq!(index_path("wasm_par_mq").unwrap(), "wa/sm/wasm_par_mq");
}

#[test]
fn index_path_is_lowercase() {
    assert_eq!(index_path("Inflector").unwrap(), "in/fl/inflector");
}

#[test]
fn index_path_refuses_what_cannot_be_a_crate_name() {
    for name in ["", "tfhe/../etc", "tfhe?x", "tfhe rs", "tfhé"] {
        let error = index_path(name);
        assert!(
            matches!(error, Err(Error::Registry(_))),
            "{name}: {error:?}"
        );
    }
}

#[test]
fn every_version_of_the_index_is_listed() {
    // Trimmed down entries of a real index file: they come in publication order, and a
    // yanked version is still a version that was published.
    let response = concat!(
        r#"{"name":"tfhe","vers":"0.5.0","deps":[],"cksum":"00","features":{},"yanked":true}"#,
        "\n",
        r#"{"name":"tfhe","vers":"0.4.2","deps":[],"cksum":"11","features":{},"yanked":false}"#,
        "\n",
        r#"{"name":"tfhe","vers":"1.0.0-alpha.1","deps":[],"cksum":"22","yanked":false}"#,
        "\n",
        "\n200"
    );
    assert_eq!(
        parse_response(URL, response).unwrap(),
        versions(&["0.5.0", "0.4.2", "1.0.0-alpha.1"])
    );
}

#[test]
fn a_crate_missing_from_the_index_was_never_published() {
    let response = "<?xml version=\"1.0\"?>\n<Error><Code>NoSuchKey</Code></Error>\n404";
    assert_eq!(parse_response(URL, response).unwrap(), []);
}

#[test]
fn any_other_answer_is_a_failure() {
    for response in ["oops\n500", "\n429", "\n000", "200", "", "{}\n", "\n200"] {
        let error = parse_response(URL, response);
        assert!(
            matches!(error, Err(Error::Registry(_))),
            "{response:?}: {error:?}"
        );
    }
}

#[test]
fn an_index_that_cannot_be_read_is_a_failure() {
    for response in [
        "not json\n200",
        "{\"name\":\"tfhe\"}\n200",
        "{\"vers\":\"not.a.version\"}\n200",
        "{\"vers\":1}\n200",
    ] {
        let error = parse_response(URL, response);
        assert!(
            matches!(error, Err(Error::Registry(_))),
            "{response:?}: {error:?}"
        );
    }
}
