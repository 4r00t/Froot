mod support;

use std::sync::{Arc, Mutex};

use froot_web::client::{HttpResponse, WebClient, WebConfig};
use froot_web::crawl::{crawl, CrawlConfig};
use froot_web::fingerprint::fingerprint;
use froot_web::headers::analyze_headers;
use support::{spawn, Response};

#[tokio::test]
async fn client_sends_auth_headers_cookie_and_custom_header() {
    let seen = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let capture = Arc::clone(&seen);
    let server = spawn(move |req| {
        let mut guard = capture.lock().unwrap();
        for (name, value) in &req.headers {
            guard.push((name.to_ascii_lowercase(), value.clone()));
        }
        Response::ok("<html><head><title>  Hello   World </title></head></html>")
            .with_header("server", "nginx/1.25")
            .with_header("content-type", "text/html; charset=utf-8")
    });

    let config = WebConfig {
        bearer_token: Some("tok".to_string()),
        api_key: Some("secret".to_string()),
        cookies: vec!["sid=abc".to_string()],
        headers: vec!["X-Custom: value".to_string()],
        ..WebConfig::default()
    };
    let client = WebClient::new(config).unwrap();
    let resp = client.get(&format!("{}/", server.base)).await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.title().as_deref(), Some("Hello World"));

    let headers = seen.lock().unwrap();
    let find = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    assert_eq!(find("authorization"), Some("Bearer tok"));
    assert_eq!(find("x-api-key"), Some("secret"));
    assert_eq!(find("cookie"), Some("sid=abc"));
    assert_eq!(find("x-custom"), Some("value"));
    assert_eq!(find("user-agent"), Some("froot/0.1.0"));
}

#[tokio::test]
async fn client_follows_redirects_and_can_disable_following() {
    let server = spawn(|req| match req.path.as_str() {
        "/redirect" => Response::ok("")
            .status(302)
            .with_header("location", "/final"),
        "/final" => Response::ok("<title>Final</title>"),
        _ => Response::ok("missing").status(404),
    });

    let client = WebClient::new(WebConfig::default()).unwrap();
    let followed = client
        .get(&format!("{}/redirect", server.base))
        .await
        .unwrap();
    assert_eq!(followed.status, 200);
    assert_eq!(followed.title().as_deref(), Some("Final"));
    assert!(followed.url.ends_with("/final"));

    let config = WebConfig {
        follow_redirects: false,
        ..WebConfig::default()
    };
    let nofollow = WebClient::new(config).unwrap();
    let resp = nofollow
        .get(&format!("{}/redirect", server.base))
        .await
        .unwrap();
    assert_eq!(resp.status, 302);
    assert_eq!(resp.location().as_deref(), Some("/final"));
}

#[tokio::test]
async fn client_rejects_invalid_or_unsupported_urls() {
    let client = WebClient::new(WebConfig::default()).unwrap();
    let err = client.get("ftp://example.com/file").await.unwrap_err();
    assert!(err.to_string().contains("http"));
}

#[test]
fn fingerprint_detects_server_language_and_cms() {
    let resp = HttpResponse {
        url: "http://example.test/".to_string(),
        status: 200,
        headers: vec![
            ("server".to_string(), "nginx/1.25".to_string()),
            ("x-powered-by".to_string(), "PHP/8.2.1".to_string()),
            (
                "set-cookie".to_string(),
                "PHPSESSID=abc; Path=/; HttpOnly".to_string(),
            ),
        ],
        body: "<html><head><meta name=\"generator\" content=\"WordPress 6.4\"><title>Site</title></head><body><script src=\"/wp-content/themes/x.js\"></script></body></html>".to_string(),
        truncated: false,
    };
    let report = fingerprint(&resp);
    let names: Vec<String> = report
        .technologies
        .iter()
        .map(|tech| tech.name.clone())
        .collect();
    assert!(names.iter().any(|name| name == "Nginx"), "{names:?}");
    assert!(names.iter().any(|name| name == "PHP"), "{names:?}");
    assert!(names.iter().any(|name| name == "WordPress"), "{names:?}");
    assert_eq!(report.generator.as_deref(), Some("WordPress 6.4"));
    assert_eq!(report.title.as_deref(), Some("Site"));
}

#[test]
fn header_analysis_flags_missing_headers_and_cookie_weaknesses() {
    let resp = HttpResponse {
        url: "https://example.test/".to_string(),
        status: 200,
        headers: vec![
            ("server".to_string(), "Apache/2.4".to_string()),
            (
                "set-cookie".to_string(),
                "session=abc; Path=/; Secure".to_string(),
            ),
            ("access-control-allow-origin".to_string(), "*".to_string()),
            (
                "access-control-allow-credentials".to_string(),
                "true".to_string(),
            ),
        ],
        body: "<html></html>".to_string(),
        truncated: false,
    };
    let report = analyze_headers(&resp, true);
    let titles: Vec<&str> = report
        .findings
        .iter()
        .map(|finding| finding.title.as_str())
        .collect();
    assert!(titles.iter().any(|t| t.contains("Content-Security-Policy")));
    assert!(titles.iter().any(|t| t.contains("Referrer-Policy")));
    assert!(titles.iter().any(|t| t.contains("CORS")));
    assert!(titles.iter().any(|t| t.contains("Server")));
    let cookie = &report.cookies[0];
    assert!(cookie.secure);
    assert!(!cookie.http_only);
    assert!(cookie.issues.iter().any(|issue| issue.contains("HttpOnly")));
    assert!(cookie.issues.iter().any(|issue| issue.contains("SameSite")));
}

#[tokio::test]
async fn crawl_visits_same_host_pages_and_skips_external_links() {
    let server = spawn(|req| {
        match req.path.as_str() {
        "/" => Response::ok(
            "<a href=\"/a\">A</a><a href=\"http://other.invalid/x\">ext</a><a href=\"/a#frag\">frag</a>",
        ),
        "/a" => Response::ok("<title>A</title><a href=\"/b\">B</a><form action=\"/login\" method=\"post\"><input name=\"user\"><input type=\"password\" name=\"pass\"></form>"),
        "/b" => Response::ok("<title>B</title>"),
        _ => Response::ok("not found").status(404),
    }
    });
    let client = WebClient::new(WebConfig::default()).unwrap();
    let report = crawl(
        &client,
        &format!("{}/", server.base),
        &CrawlConfig {
            max_pages: 10,
            max_depth: 3,
        },
    )
    .await
    .unwrap();
    let urls: Vec<&str> = report.pages.iter().map(|page| page.url.as_str()).collect();
    assert!(urls.iter().any(|url| url.ends_with('/')));
    assert!(urls.iter().any(|url| url.ends_with("/a")));
    assert!(urls.iter().any(|url| url.ends_with("/b")));
    assert!(!urls.iter().any(|url| url.contains("other.invalid")));
    assert_eq!(report.forms.len(), 1);
    assert_eq!(report.forms[0].action, "/login");
    assert!(report.forms[0].method.eq_ignore_ascii_case("post"));
    assert!(report.forms[0].inputs.iter().any(|input| input == "pass"));
}
