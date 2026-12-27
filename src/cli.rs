use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "projguard",
    version,
    about = "أداة سريعة لتحليل المشاريع، إحصاء الكود، وكشف الأسرار المكشوفة"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}
#[derive(Subcommand, Debug)]
pub enum HookAction {
    /// تثبيت pre-commit hook لفحص الملفات المضافة قبل Commit
    Install {
        #[arg(short, long, default_value = ".")]
        path: PathBuf,

        #[arg(long, default_value_t = false)]
        force: bool,
    },
}
#[derive(Subcommand, Debug)]
pub enum Commands {


/// فحص أخطاء الإعدادات والجاهزية الإنتاجية (env, Docker, CORS, GitHub Actions)
    Misconfig {
        #[arg(short, long, default_value = ".")]
        path: PathBuf,

        #[arg(short, long)]
        output: Option<PathBuf>,

        /// إرجاع exit code 1 عند وجود مخالفات (مناسب لـ CI)
        #[arg(long, default_value_t = true)]
        strict: bool,
    },






/// تدقيق التبعيات وملفات القفل (lockfiles) وسياسة التراخيص
    DepsAudit {
        #[arg(short, long, default_value = ".")]
        path: PathBuf,

        #[arg(short, long)]
        output: Option<PathBuf>,

        /// إرجاع exit code 1 عند وجود مخالفات (مناسب لـ CI)
        #[arg(long, default_value_t = true)]
        strict: bool,
    },





/// فحص سجل Git التاريخي لكشف الأسرار الحالية والمحذوفة
    HistoryScan {
        #[arg(short, long, default_value = ".")]
        path: PathBuf,

        /// عدد الـ commits الأخيرة (يُستخدم إذا لم يُحدد --range)
        #[arg(short, long, default_value_t = 50)]
        commits: usize,

        /// نطاق commits صريح مثل HEAD~10..HEAD
        #[arg(long)]
        range: Option<String>,

        #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,

        #[arg(short, long)]
        output: Option<PathBuf>,
    },


    /// إدارة Git Hooks (مثل pre-commit)
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },
    /// فحص شامل للمشروع (إحصائيات، أكبر الملفات، وفحص الأسرار)
    Scan {

/// تعطيل الكاش التدريجي (.projguard/cache.json)
        #[arg(long, default_value_t = false)]
        no_cache: bool,

        /// فحص الملفات المتأثرة فقط بالنسبة لمرجع Git (مثلاً main أو origin/main..HEAD)
        #[arg(long)]
        changed_since: Option<String>,

        /// طباعة ملخص التقرير مقسماً حسب حزم/خدمات الـ Monorepo
        #[arg(long, default_value_t = false)]
        workspace: bool,



        /// فحص الملفات الجاهزة للرفع فقط (git staged files)
        #[arg(long, default_value_t = false)]
        staged: bool,
        /// مسار المجلد المراد فحصه
        #[arg(short, long, default_value = ".")]
        path: PathBuf,

        /// عدد أكبر الملفات المراد عرضها
        #[arg(short, long, default_value_t = 10)]
        top: usize,

        /// تنبيه إذا تجاوز حجم الملف هذا الحد (بالميجابايت)
        #[arg(long, default_value_t = 5.0)]
        max_size_mb: f64,

        /// صيغة الإخراج
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,

        /// تفعيل فحص الأسرار والمفاتيح الحساسة
        #[arg(long, default_value_t = true)]
        check_secrets: bool,

        /// حفظ التقرير في ملف بدل طباعته فقط
        #[arg(short, long)]
        output: Option<PathBuf>,
        
    },
    /// إنشاء ملف إعدادات افتراضي .projguard.toml في المشروع
    Init {
        #[arg(short, long, default_value = ".")]
        path: PathBuf,
    },

    /// فحص جاهزية المشروع للنشر و Git (يرجع exit code 1 عند وجود مشاكل)
    Doctor {
        #[arg(short, long, default_value = ".")]
        path: PathBuf,
        /// فحص الملفات الجاهزة للرفع فقط (git staged files)
        #[arg(long, default_value_t = false)]
        staged: bool,
    },

    /// مقارنة الفحص الحالي مع لقطة baseline.json سابقة
    Diff {
        #[arg(short, long, default_value = ".")]
        path: PathBuf,
        #[arg(short, long)]
        baseline: PathBuf,
    },

    /// عرض الملفات المؤقتة والفارغة والمكررة (آمن: dry-run افتراضياً)
    CleanPreview {
        #[arg(short, long, default_value = ".")]
        path: PathBuf,
        /// تفعيل الحذف الفعلي للملفات المؤقتة والفارغة فقط
        #[arg(long, default_value_t = false)]
        delete: bool,
    },
}

#[derive(ValueEnum, Clone, Debug)]
pub enum OutputFormat {
    Text,
    Json,
    Markdown,
    Sarif,
}