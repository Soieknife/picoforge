//! 使用滚动文件与控制台输出器的日志初始化。

use directories::ProjectDirs;
use log::LevelFilter;
use log4rs::{
    append::{
        console::{ConsoleAppender, Target},
        rolling_file::{
            RollingFileAppender,
            policy::compound::{
                CompoundPolicy, roll::delete::DeleteRoller, trigger::size::SizeTrigger,
            },
        },
    },
    config::{Appender, Logger, Root},
    encode::pattern::PatternEncoder,
};
use std::fs;

/// 使用自定义配置初始化 log4rs，支持标准输出与文件日志。
pub fn logger_init() {
    let qual = "in";
    let org = "suyogtandel";
    let app = "picoforge";

    // 使用 ProjectDirs 确定日志文件路径，以实现跨平台兼容
    let log_file_path = {
        let log_dir = if let Some(proj_dirs) = ProjectDirs::from(qual, org, app) {
            proj_dirs.data_local_dir().join("logs")
        } else {
            eprintln!("无法确定项目目录，将回退到本地目录。");
            std::path::PathBuf::from("logs")
        };

        if let Err(e) = fs::create_dir_all(&log_dir) {
            eprintln!("无法在 {:?} 创建日志目录：{}", log_dir, e);
        }

        log_dir.join("picoforge.log")
    };

    // TODO：增加基于会话的日志文件或带旧文件归档的滚动日志，避免单个日志文件过大。
    let size_trigger = SizeTrigger::new(10 * 1024 * 1024); // 10 MB 上限
    let roller = DeleteRoller::new();
    let policy = CompoundPolicy::new(Box::new(size_trigger), Box::new(roller));

    // 文件输出器（Appender）
    let logfile = RollingFileAppender::builder()
        .encoder(Box::new(PatternEncoder::new(
            "[{d(%Y-%m-%d %H:%M:%S %Z)} {l} {t}] {m}{n}",
        )))
        .build(log_file_path, Box::new(policy))
        .unwrap();

    // 控制台输出器（Appender）
    let stdout = ConsoleAppender::builder()
        .target(Target::Stdout)
        .encoder(Box::new(PatternEncoder::new(
            "[{d(%Y-%m-%d %H:%M:%S %Z)} {h({l})} {t}] {m}{n}",
        )))
        .build();

    let app_level = if cfg!(debug_assertions) {
        LevelFilter::Trace
    } else {
        LevelFilter::Info
    };

    let config = log4rs::Config::builder()
        .appender(Appender::builder().build("stdout", Box::new(stdout)))
        .appender(Appender::builder().build("logfile", Box::new(logfile)))
        .logger(
            Logger::builder()
                .appenders(["stdout", "logfile"])
                .additive(false)
                .build("picoforge", app_level),
        )
        .logger(Logger::builder().build("gpui", LevelFilter::Error))
        .logger(Logger::builder().build("gpui_component", LevelFilter::Error))
        .logger(Logger::builder().build("gpui_base", LevelFilter::Error))
        .logger(Logger::builder().build("gpui_linux", LevelFilter::Error))
        .logger(Logger::builder().build("wgpu_core", LevelFilter::Error))
        .build(
            Root::builder()
                .appenders(vec!["logfile", "stdout"])
                .build(LevelFilter::Error),
        )
        .unwrap();

    log4rs::init_config(config).unwrap();
}
