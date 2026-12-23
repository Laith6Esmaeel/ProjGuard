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
pub enum Commands {
    /// فحص شامل للمشروع (إحصائيات، أكبر الملفات، وفحص الأسرار)
    Scan {





        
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