mod support;

use std::sync::{Arc, Mutex};

use froot_web::client::{HttpResponse, WebClient, WebConfig};
use froot_web::crawl::{crawl, CrawlConfig};
use froot_web::discover::{discover, DiscoverConfig};
use froot_web::fingerprint::fingerprint;
use froot_web::fuzz::{fuzz, FuzzConfig};
use froot_web::headers::analyze_headers;
use froot_web::params::{discover_params, ParamsConfig};
use froot_web::scan::{run_scan, ScanConfig};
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
async fn discover_reports_different_statuses_and_sensitive_paths() {
    let server = spawn(|req| match req.path.as_str() {
        "/admin" => Response::ok("<title>Admin</title>login"),
        "/.env" => Response::ok("SECRET=1"),
        "/forbidden" => Response::ok("denied").status(403),
        _ => Response::ok("not found").status(404),
    });
    let client = WebClient::new(WebConfig::default()).unwrap();
    let report = discover(
        &client,
        &format!("{}/", server.base),
        &DiscoverConfig {
            words: vec![
                "admin".into(),
                ".env".into(),
                "forbidden".into(),
                "missing".into(),
            ],
            method: "GET".into(),
        },
    )
    .await
    .unwrap();
    assert_eq!(report.baseline_status, Some(404));
    let paths: Vec<&str> = report
        .results
        .iter()
        .map(|result| result.path.as_str())
        .collect();
    assert!(paths.contains(&"/admin"), "{paths:?}");
    assert!(paths.contains(&"/.env"), "{paths:?}");
    assert!(paths.contains(&"/forbidden"), "{paths:?}");
    assert!(!paths.contains(&"/missing"), "{paths:?}");
    assert!(report
        .findings
        .iter()
        .any(|finding| finding.title.contains("Sensitive path")));
}

#[tokio::test]
async fn discover_suppresses_soft_404_pages() {
    let server = spawn(|req| match req.path.as_str() {
        "/real" => Response::ok("<title>Real</title>real page content"),
        _ => Response::ok("<title>Not found</title>not found page content"),
    });
    let client = WebClient::new(WebConfig::default()).unwrap();
    let report = discover(
        &client,
        &format!("{}/", server.base),
        &DiscoverConfig {
            words: vec!["real".into(), "missing".into(), "another".into()],
            method: "GET".into(),
        },
    )
    .await
    .unwrap();
    assert_eq!(report.baseline_status, Some(200));
    let paths: Vec<&str> = report
        .results
        .iter()
        .map(|result| result.path.as_str())
        .collect();
    assert_eq!(paths, vec!["/real"]);
}

#[tokio::test]
async fn params_detects_length_reflection_and_status_changes() {
    let server = spawn(|req| {
        if req.path.contains("debug=") {
            Response::ok("<html>debug mode enabled with extra diagnostics</html>")
        } else if req.path.contains("q=") {
            Response::ok(format!("<html>results for {}", req.path))
        } else if req.path.contains("boom=") {
            Response::ok("server error").status(500)
        } else {
            Response::ok("<html>home page</html>")
        }
    });
    let client = WebClient::new(WebConfig::default()).unwrap();
    let report = discover_params(
        &client,
        &format!("{}/?existing=1", server.base),
        &ParamsConfig {
            words: vec!["missing".into(), "debug".into(), "q".into(), "boom".into()],
            method: "GET".into(),
        },
    )
    .await
    .unwrap();
    assert_eq!(report.baseline_status, 200);
    let names: Vec<&str> = report
        .results
        .iter()
        .map(|result| result.name.as_str())
        .collect();
    assert!(names.contains(&"debug"), "{names:?}");
    assert!(names.contains(&"q"), "{names:?}");
    assert!(names.contains(&"boom"), "{names:?}");
    assert!(!names.contains(&"missing"), "{names:?}");
    let q = report
        .results
        .iter()
        .find(|result| result.name == "q")
        .unwrap();
    assert!(q.reflected);
    assert!(q.reasons.iter().any(|reason| reason.contains("reflected")));
    let debug = report
        .results
        .iter()
        .find(|result| result.name == "debug")
        .unwrap();
    assert!(debug.reasons.iter().any(|reason| reason.contains("length")));
    let boom = report
        .results
        .iter()
        .find(|result| result.name == "boom")
        .unwrap();
    assert!(boom.reasons.iter().any(|reason| reason.contains("status")));
}

#[tokio::test]
async fn fuzz_substitutes_url_body_and_headers_and_filters_results() {
    let requests = Arc::new(Mutex::new(Vec::<support::Request>::new()));
    let capture = Arc::clone(&requests);
    let server = spawn(move |req| {
        capture.lock().unwrap().push(req.clone());
        if req.path.contains("big") {
            Response::ok("x".repeat(200))
        } else {
            Response::ok(format!(
                "<title>{}</title>{}",
                req.header("x-probe").unwrap_or("none"),
                req.body
            ))
        }
    });
    let client = WebClient::new(WebConfig::default()).unwrap();
    let report = fuzz(
        &client,
        &format!("{}/search?q=FUZZ", server.base),
        &FuzzConfig {
            words: vec!["hello".into(), "big".into()],
            method: "POST".into(),
            body: Some("value=FUZZ".into()),
            content_type: Some("application/x-www-form-urlencoded".into()),
            headers: vec![("X-Probe".into(), "FUZZ".into())],
            filter_status: Vec::new(),
            filter_size: vec![200],
            threads: 2,
        },
    )
    .await
    .unwrap();
    assert_eq!(report.total, 2);
    assert_eq!(report.results.len(), 1);
    let result = &report.results[0];
    assert_eq!(result.word, "hello");
    assert_eq!(result.status, Some(200));
    assert_eq!(result.title.as_deref(), Some("hello"));
    assert!(result.url.contains("q=hello"));
    let seen = requests.lock().unwrap();
    let hello = seen
        .iter()
        .find(|req| req.path.contains("q=hello"))
        .expect("hello request captured");
    assert_eq!(hello.body, "value=hello");
    assert_eq!(hello.header("x-probe"), Some("hello"));
    assert_eq!(
        hello.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
}

#[tokio::test]
async fn fuzz_requires_fuzz_marker_in_url() {
    let client = WebClient::new(WebConfig::default()).unwrap();
    let err = fuzz(
        &client,
        "http://127.0.0.1:1/no-marker",
        &FuzzConfig {
            words: vec!["a".into()],
            ..FuzzConfig::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("FUZZ"));
}

#[tokio::test]
async fn scan_combines_fingerprint_headers_crawl_and_discovery() {
    let server = spawn(|req| match req.path.as_str() {
        "/" => {
            Response::ok("<title>Root</title><a href=\"/a\">A</a><script src=\"/app.js\"></script>")
                .with_header("server", "nginx/1.25")
                .with_header("x-powered-by", "PHP/8.2")
        }
        "/a" => Response::ok("<title>Page A</title>"),
        "/robots.txt" => Response::ok("User-agent: *\nDisallow: /admin"),
        "/swagger.json" => Response::ok("{\"openapi\":\"3.0.0\"}"),
        _ => Response::ok("not found").status(404),
    });
    let client = WebClient::new(WebConfig::default()).unwrap();
    let report = run_scan(
        &client,
        &format!("{}/", server.base),
        &ScanConfig {
            crawl: CrawlConfig {
                max_pages: 5,
                max_depth: 2,
            },
            discover_words: vec!["robots.txt".into(), "swagger.json".into(), "missing".into()],
            discover_enabled: true,
        },
    )
    .await
    .unwrap();
    assert!(report
        .fingerprint
        .technologies
        .iter()
        .any(|tech| tech.name == "Nginx"));
    assert!(!report.headers.findings.is_empty());
    assert_eq!(report.crawl.pages.len(), 2);
    let discover = report.discover.expect("discovery ran");
    assert!(discover
        .results
        .iter()
        .any(|result| result.path == "/robots.txt"));
    assert!(report.tls.is_none());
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
