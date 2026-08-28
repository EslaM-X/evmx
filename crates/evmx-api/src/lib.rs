//! # evmx-api
//!
//! مِحوَل HTTP فوق [`evmx_analysis`] — **ولا منطق فيه**.
//!
//! ```text
//! طلب HTTP ──► تفكيك ──► المعالج القائم ──► JSON
//! ```
//!
//! لا منطق كشف، ولا منطق RPC. فما يمكن اختباره يبقى في المكتبة
//! (`docs/03 §2`)، وهذه الطبقة تنقل فحسب.
//!
//! ## والتوجيه مفصولٌ عن المقبس
//!
//! [`respond`] دالةٌ نقية: طريقةٌ ومسارٌ وجسم ⟶ رمزٌ ونص. فيُختبَر عقدُ
//! السلك **بلا فتح منفذ**، ويبقى [`serve`] غلافًا رقيقًا فوقها.

#![forbid(unsafe_code)]

use evmx_analysis::Analysis;
use evmx_analysis::api::handle_json;
use evmx_rpc::TraceProvider;

/// المسار الوحيد اليوم.
pub const ANALYZE_PATH: &str = "/v1/analyze";

/// يوجّه الطلب ويُنتج الردّ — **بلا مقبس**.
///
/// # ورمزُ HTTP يصف الطلب لا الحكم
///
/// | الحال | الرمز |
/// |---|---|
/// | `INVALID_REQUEST` | `400` — الطلب نفسه خاطئ |
/// | ما عداها | `200` — التحليل جرى، وحصيلته **مصنَّفة في الجسم** |
///
/// فـ`EVIDENCE_UNAVAILABLE` ليست `404`: التحليل جرى وأجاب. وجعلُها رمزًا
/// آخر يفرض على المستهلك قراءة قناتين لمعرفة ما جرى، ويغري بمعاملة غياب
/// الدليل كأنه لا شيء.
pub fn respond<P: TraceProvider>(
    provider: &P,
    method: &str,
    path: &str,
    body: &str,
) -> (u16, String) {
    if path != ANALYZE_PATH {
        return (404, error_body("المسار غير موجود"));
    }
    if method != "POST" {
        return (405, error_body("الطريقة غير مسموحة — استعمل POST"));
    }

    let outcome = handle_json(provider, body);
    let code = match outcome {
        Analysis::InvalidRequest { .. } => 400,
        _ => 200,
    };
    let json = serde_json::to_string(&outcome)
        .unwrap_or_else(|e| error_body(&format!("تعذّرت كتابة الردّ: {e}")));
    (code, json)
}

/// خطأٌ بنفس شكل سائر الردود — لا شكلَ ثانيًا للمستهلك.
fn error_body(reason: &str) -> String {
    serde_json::json!({ "status": "INVALID_REQUEST", "reason": reason }).to_string()
}

/// يخدم طلبًا **واحدًا** من خادمٍ قائم.
///
/// وهو المسار الفعلي الذي يمرّ به كل طلب. وإتاحتُه وحدَه تجعل عقدَ السلك
/// قابلًا للاختبار على مقبسٍ حقيقي **بلا حلقةٍ لا تنتهي**.
pub fn serve_once<P: TraceProvider>(
    provider: &P,
    server: &tiny_http::Server,
) -> std::io::Result<()> {
    let mut request = server.recv()?;

    let mut body = String::new();
    // جسمٌ لا يُقرأ يُعامَل جسمًا فارغًا — والمعالج يرفضه مصنَّفًا.
    let _ = std::io::Read::read_to_string(request.as_reader(), &mut body);

    let (code, json) = respond(
        provider,
        request.method().as_str(),
        request.url().split('?').next().unwrap_or(""),
        &body,
    );

    let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
        .expect("ترويسة ثابتة");
    request.respond(
        tiny_http::Response::from_string(json)
            .with_status_code(code)
            .with_header(header),
    )
}

/// يشغّل الخادم على `addr` حتى يُقطع.
///
/// وهو **حلقةٌ فوق [`serve_once`]** — فلا شيء يُختبَر هنا لا يُختبَر هناك.
pub fn serve<P: TraceProvider>(provider: &P, addr: &str) -> std::io::Result<()> {
    let server = tiny_http::Server::http(addr).map_err(|e| std::io::Error::other(e.to_string()))?;
    loop {
        serve_once(provider, &server)?;
    }
}
