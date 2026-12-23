use anyhow::Result;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// يهيئ إشارة Ctrl+C لإيقاف العمليات المتوازية دون إنهاء مفاجئ غير منضبط
pub fn install_cancel_handler() -> Result<Arc<AtomicBool>> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&cancelled);

    ctrlc::set_handler(move || {
        flag.store(true, Ordering::SeqCst);
        eprintln!("\n[projguard] تم استلام Ctrl+C — جاري إنهاء الفحص بأمان...");
    })?;

    Ok(cancelled)
}

#[inline]
pub fn is_cancelled(flag: &AtomicBool) -> bool {
    flag.load(Ordering::SeqCst)
}