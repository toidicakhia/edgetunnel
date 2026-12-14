//! HTML pages. Static bodies lifted verbatim from `src/html/*` into asset
//! files (they contain no interpolations); `html1101` is generated.

pub fn admin_page() -> &'static str {
    include_str!("assets/admin.html")
}

pub fn login_page() -> &'static str {
    include_str!("assets/login.html")
}

pub fn no_admin_page() -> &'static str {
    include_str!("assets/no_admin.html")
}

pub fn no_kv_page() -> &'static str {
    include_str!("assets/no_kv.html")
}

pub fn nginx_page() -> &'static str {
    include_str!("assets/nginx.html")
}

pub fn html1101(host: &str, access_ip: &str) -> String {
    let now = worker::Date::now();
    let js_date: js_sys::Date = now.into();
    let formatted = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        js_date.get_full_year() as i64,
        js_date.get_month() as i64 + 1,
        js_date.get_date() as i64,
        js_date.get_hours() as i64,
        js_date.get_minutes() as i64,
        js_date.get_seconds() as i64,
    );
    let random_bytes = crate::rng::random_bytes(8);
    let randomstr: String = random_bytes.iter().map(|b| format!("{:02x}", b)).collect();
    HTML1101_TEMPLATE
        .replace("{HOST}", host)
        .replace("{ACCESS_IP}", access_ip)
        .replace("{RAY_ID}", &randomstr)
        .replace("{TIMESTAMP}", &formatted)
}

const HTML1101_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="en-US">
<head>
<title>Worker Threw Exception | {HOST} | Cloudflare</title>
<meta charset="UTF-8" />
<meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
<meta http-equiv="X-UA-Compatible" content="IE=Edge" />
<meta name="robots" content="noindex, nofollow" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<link rel="stylesheet" id="cf_styles-css" href="/cdn-cgi/styles/cf.errors.css" />
<style>body{margin:0;padding:0}</style>

<script>
  if (!navigator.cookieEnabled) {
    window.addEventListener('DOMContentLoaded', function () {
      var cookieEl = document.getElementById('cookie-alert');
      if (cookieEl) cookieEl.style.display = 'block';
    });
  }
</script>
</head>
<body>
    <div id="cf-wrapper">
        <div class="cf-alert cf-alert-error cf-cookie-error" id="cookie-alert" data-translate="enable_cookies">Please enable cookies.</div>
        <div id="cf-error-details" class="cf-error-details-wrapper">
            <div class="cf-wrapper cf-header cf-error-overview">
                <h1>
                    <span class="cf-error-type" data-translate="error">Error</span>
                    <span class="cf-error-code">1101</span>
                    <small class="heading-ray-id">Ray ID: {RAY_ID} &bull; {TIMESTAMP} UTC</small>
                </h1>
                <h2 class="cf-subheadline" data-translate="error_desc">Worker Threw Exception</h2>
            </div>

            <div class="cf-section cf-wrapper">
                <div class="cf-columns two">
                    <div class="cf-column">
                        <h2 data-translate="what_happened">What happened?</h2>
                        <p>You've requested a page on a website ({HOST}) that is on the <a href="https://www.cloudflare.com/5xx-error-landing?utm_source=error_100x" target="_blank">Cloudflare</a> network. An unknown error occurred while rendering the page.</p>
                    </div>

                    <div class="cf-column">
                        <h2 data-translate="what_can_i_do">What can I do?</h2>
                        <p><strong>If you are the owner of this website:</strong><br />Refer to <a href="https://developers.cloudflare.com/workers/observability/errors/" target="_blank">Workers - Errors and Exceptions</a> and check Workers logs for {HOST}.</p>
                    </div>
                </div>
            </div>

            <div class="cf-error-footer cf-wrapper w-240 lg:w-full py-10 sm:py-4 sm:px-8 mx-auto text-center sm:text-left border-solid border-0 border-t border-gray-300">
                <p class="text-13">
                    <span class="cf-footer-item sm:block sm:mb-1">Cloudflare Ray ID: <strong class="font-semibold">{RAY_ID}</strong></span>
                    <span class="cf-footer-separator sm:hidden">&bull;</span>
                    <span id="cf-footer-item-ip" class="cf-footer-item hidden sm:block sm:mb-1">
                        Your IP:
                        <button type="button" id="cf-footer-ip-reveal" class="cf-footer-ip-reveal-btn">Click to reveal</button>
                        <span class="hidden" id="cf-footer-ip">{ACCESS_IP}</span>
                        <span class="cf-footer-separator sm:hidden">&bull;</span>
                    </span>
                    <span class="cf-footer-item sm:block sm:mb-1"><span>Performance &amp; security by</span> <a rel="noopener noreferrer" href="https://www.cloudflare.com/5xx-error-landing" id="brand_link" target="_blank">Cloudflare</a></span>
                </p>
                <script>
                    (function(){
                        function d(){
                            var b=document.getElementById("cf-footer-item-ip"),c=document.getElementById("cf-footer-ip-reveal");
                            if(b&&c&&"classList"in b){
                                b.classList.remove("hidden");
                                c.addEventListener("click",function(){
                                    c.classList.add("hidden");
                                    document.getElementById("cf-footer-ip").classList.remove("hidden");
                                });
                            }
                        }
                        if(document.addEventListener)document.addEventListener("DOMContentLoaded",d);
                    })();
                </script>
            </div>
        </div>
    </div>
</body>
</html>"##;
