//! مزوّدٌ يقرأ أدلة مسجَّلة من القرص — **لإعادة الإنتاج، لا للإنتاج**.
//!
//! # لماذا يوجد أصلًا
//!
//! `INV-6`: الأدلة مجمَّدة ومهشَّمة، و`cargo test` يعمل **بلا شبكة**. فاختبارُ
//! طبقة الإحضار ضدّ RPC حيّ يكسر ذلك: يصير نجاحُ الاختبار دالةً في حالة
//! الشبكة يوم التشغيل، لا في الشفرة.
//!
//! فالمُختبَر هنا **التحويل والتصنيف**، لا الاتصال.
//!
//! # ويتحقق من الهاش قبل التسليم
//!
//! قيمةُ المسجَّلات كلها في إعادة الإنتاج. ومزوّدٌ يسلّم بايتات بلا إثبات
//! أنها المسجَّلة يجعل تعديلًا صامتًا في دليل يُنتج حكمًا مختلفًا **بصمت**.
//!
//! والمستودع يحرس هذا في الاختبارات اليوم. وهنا ينتقل الحارس من «وقت
//! الاختبار» إلى «وقت الاستعمال».

use crate::{
    ChainId, DEFAULT_MAX_PAYLOAD_BYTES, ProviderError, RawSource, RawTrace, TraceProvider,
};
use evmx_core::B256;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

/// ما يُقرأ من `manifest.json` — وما لا يُقرأ منه يُتجاهل.
#[derive(serde::Deserialize)]
struct Manifest {
    /// **رقم الشبكة — جزءٌ من هويّة الدليل لا وصفٌ له.**
    ///
    /// وغيابُه خطأ لا يُتسامح معه: دليلٌ بلا شبكة يمكن فتحه على أي شبكة،
    /// فيُنتج تقريرًا صحيح الشكل عن معاملةٍ أخرى — وهو العيب عينه الذي
    /// يمنعه حارس `eth_chainId` في المسار الحيّ.
    chain: Option<u64>,
    tx_hash: Option<String>,
    stored_as: String,
    source_host: String,
    payload_bytes: u64,
    raw_sha256: String,
}

/// دليلٌ مفهرَس: مساره، ومنشؤه، وهاشه المتوقَّع.
struct Entry {
    dir: PathBuf,
    stored_as: String,
    source_host: String,
    payload_bytes: u64,
    raw_sha256: String,
}

/// يقرأ الأدلة المسجَّلة من مجلد، مفهرَسةً بهاش المعاملة.
pub struct RecordedProvider {
    index: BTreeMap<B256, Entry>,
    max_payload_bytes: usize,
    chain: ChainId,
}

impl RecordedProvider {
    /// يفهرس كل مجلد فرعي يحمل `manifest.json` **بهاش معاملة**.
    ///
    /// وما لا يحمل `tx_hash` يُتخطّى بلا خطأ: أقدم دليلين في المستودع
    /// (`0002` و`0003`) التُقطا قبل أن يسجّل المُلتقِط الهاش، فهما خارج
    /// الفهرسة بحكم الدليل لا بحكم عطب.
    /// # والشبكة تُقرأ من الدليل، ولا تُفرَض عليه
    ///
    /// كان `chain` يُصرَّح به لأن الصيغة لم تكن تحمله. وقد صارت تحمله:
    ///
    /// * الـmanifest يطابق `chain` ⟶ يُفهرَس.
    /// * يخالفه ⟶ **يُتخطّى** — دليلُ شبكةٍ أخرى، وذلك ليس عطبًا.
    /// * بلا حقل `chain` ⟶ **خطأ مسمّى**. فدليلٌ يقبل أن يُفتح على أي شبكة
    ///   هو ما يُنتج تقريرًا صحيح الشكل عن معاملةٍ أخرى.
    ///
    /// فالمعامل صار **أي شبكةٍ نفهرس من هذا المجلد**، لا **ما نفترضه عنه**.
    pub fn open(root: impl AsRef<Path>, chain: ChainId) -> Result<Self, ProviderError> {
        let root = root.as_ref();
        let read = std::fs::read_dir(root).map_err(|e| ProviderError::Unreachable {
            host: root.display().to_string(),
            detail: e.to_string(),
        })?;

        let mut index = BTreeMap::new();
        for entry in read.flatten() {
            let dir = entry.path();
            let manifest_path = dir.join("manifest.json");
            if !manifest_path.exists() {
                continue;
            }
            let text = std::fs::read_to_string(&manifest_path).map_err(|e| {
                ProviderError::Unreachable {
                    host: manifest_path.display().to_string(),
                    detail: e.to_string(),
                }
            })?;
            let manifest: Manifest =
                serde_json::from_str(&text).map_err(|e| ProviderError::Malformed {
                    host: manifest_path.display().to_string(),
                    detail: e.to_string(),
                })?;

            // هويّة الشبكة قبل كل شيء: بلا حقلٍ لا يُفهرَس الدليل أصلًا.
            let Some(declared) = manifest.chain else {
                return Err(ProviderError::Malformed {
                    host: manifest_path.display().to_string(),
                    detail: "manifest بلا حقل chain — هويّة الشبكة جزءٌ من الدليل".to_owned(),
                });
            };
            // دليلُ شبكةٍ أخرى: يُتخطّى، ولا يُعامَل عطبًا.
            if ChainId(declared) != chain {
                continue;
            }

            let Some(hash) = manifest.tx_hash.as_deref() else {
                continue;
            };
            let Ok(tx) = hash.parse::<B256>() else {
                return Err(ProviderError::Malformed {
                    host: manifest_path.display().to_string(),
                    detail: format!("tx_hash غير صالح: {hash}"),
                });
            };
            index.insert(
                tx,
                Entry {
                    dir,
                    stored_as: manifest.stored_as,
                    source_host: manifest.source_host,
                    payload_bytes: manifest.payload_bytes,
                    raw_sha256: manifest.raw_sha256,
                },
            );
        }
        Ok(Self {
            index,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            chain,
        })
    }

    /// حدٌّ أضيق — للاختبار، ولمن يعرف قيود ذاكرته.
    pub fn with_max_payload_bytes(mut self, limit: usize) -> Self {
        self.max_payload_bytes = limit;
        self
    }

    /// المعاملات المفهرسة.
    pub fn indexed(&self) -> impl Iterator<Item = &B256> {
        self.index.keys()
    }
}

fn read_payload(entry: &Entry) -> Result<String, ProviderError> {
    let path = entry.dir.join(&entry.stored_as);
    let file = std::fs::File::open(&path).map_err(|e| ProviderError::Unreachable {
        host: path.display().to_string(),
        detail: e.to_string(),
    })?;

    let mut out = String::new();
    let read = if entry.stored_as.ends_with(".gz") {
        flate2::read::GzDecoder::new(file).read_to_string(&mut out)
    } else {
        std::io::BufReader::new(file).read_to_string(&mut out)
    };
    read.map_err(|e| ProviderError::Malformed {
        host: path.display().to_string(),
        detail: e.to_string(),
    })?;
    Ok(out)
}

impl TraceProvider for RecordedProvider {
    fn chain(&self) -> ChainId {
        self.chain
    }

    fn fetch(&self, tx: B256) -> Result<RawTrace, ProviderError> {
        let Some(entry) = self.index.get(&tx) else {
            return Err(ProviderError::TransactionNotFound { tx });
        };

        // الحدّ يُفحص من الـmanifest **قبل** القراءة: فحصٌ بعد التحميل يكون
        // قد حمّل ما يريد الحدّ منعه.
        let declared = entry.payload_bytes as usize;
        if declared > self.max_payload_bytes {
            return Err(ProviderError::TooLarge {
                bytes: Some(declared),
                limit: self.max_payload_bytes,
            });
        }

        let payload = read_payload(entry)?;

        // الطول المُعلَن يطابق المقروء — وإلا فالدليل ليس ما سُجِّل.
        if payload.len() != declared {
            return Err(ProviderError::Malformed {
                host: entry.dir.display().to_string(),
                detail: format!("الطول {} يخالف المُعلَن {declared}", payload.len()),
            });
        }

        // والهاش كذلك. هنا تنتقل ضمانةُ `INV-6` من الاختبار إلى الاستعمال.
        let digest = format!(
            "0x{:x}",
            <sha2::Sha256 as sha2::Digest>::digest(payload.as_bytes())
        );
        if digest != entry.raw_sha256 {
            return Err(ProviderError::Malformed {
                host: entry.dir.display().to_string(),
                detail: format!("الهاش {digest} يخالف المسجَّل {}", entry.raw_sha256),
            });
        }

        let tx_path = entry.dir.join("S1.raw");
        let transaction =
            std::fs::read_to_string(&tx_path).map_err(|e| ProviderError::Unreachable {
                host: tx_path.display().to_string(),
                detail: e.to_string(),
            })?;

        Ok(RawTrace {
            tx,
            payload,
            transaction,
            provenance: RawSource {
                chain: self.chain,
                method: "debug_traceTransaction",
                endpoint_host: entry.source_host.clone(),
                recorded: true,
            },
        })
    }

    fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }
}
