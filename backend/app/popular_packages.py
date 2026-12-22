"""Verified top popular packages & benign context lists across 7 ecosystems (SRS FR-8).

Grounded in real registry download rankings and supply-chain threat research.
"""

POPULAR_NPM = {
    "lodash", "chalk", "debug", "commander", "semver", "react", "react-dom",
    "express", "axios", "tslib", "uuid", "minimatch", "dotenv", "fs-extra",
    "async", "js-yaml", "glob", "cors", "prop-types", "rimraf", "typescript",
    "esbuild", "webpack", "vite", "rollup", "eslint", "prettier", "jest",
    "vitest", "mocha", "body-parser", "accepts", "zod", "moment", "dayjs",
    "cross-env", "next", "vue", "svelte", "tailwindcss", "postcss", "socket.io",
    "ws", "jsonwebtoken", "bcrypt", "sharp", "node-gyp", "prisma", "puppeteer",
    "event-stream", "ua-parser-js", "colors", "faker", "lodash-utils",
}

POPULAR_PYPI = {
    "boto3", "botocore", "packaging", "typing-extensions", "certifi", "idna",
    "urllib3", "charset-normalizer", "requests", "cryptography", "pyyaml",
    "pluggy", "cffi", "python-dateutil", "pycparser", "pygments", "pydantic",
    "pydantic-core", "numpy", "setuptools", "pandas", "scipy", "scikit-learn",
    "torch", "tensorflow", "flask", "django", "fastapi", "uvicorn", "httpx",
    "pytest", "black", "ruff", "mypy", "sqlalchemy", "psycopg2", "redis",
    "celery", "pillow", "matplotlib", "beautifulsoup4", "lxml", "wheel", "pip",
    "python-dotenv", "aiohttp", "rich", "colorama", "click", "typer", "jinja2",
}

POPULAR_CARGO = {
    "hashbrown", "syn", "getrandom", "rand", "rand-core", "rand_core",
    "bitflags", "base64", "libc", "thiserror", "serde", "serde-json",
    "serde_json", "serde_derive", "tokio", "cfg-if", "itertools",
    "proc-macro2", "unicode-ident", "memchr", "itoa", "anyhow", "clap",
    "rust_decimal", "reqwest", "axum", "openssl-sys", "libz-sys", "regex",
    "chrono", "tracing", "hyper", "futures", "log", "once_cell",
}

POPULAR_GO = {
    "github.com/stretchr/testify",
    "github.com/onsi/ginkgo/v2",
    "github.com/onsi/gomega",
    "github.com/gin-gonic/gin",
    "github.com/go-chi/chi/v5",
    "github.com/labstack/echo/v4",
    "github.com/gorilla/mux",
    "github.com/google/go-cmp/cmp",
    "github.com/spf13/cobra",
    "github.com/spf13/viper",
    "github.com/mitchellh/mapstructure",
    "github.com/samber/lo",
    "go.uber.org/zap",
    "github.com/sirupsen/logrus",
    "github.com/rs/zerolog",
    "gorm.io/gorm",
    "github.com/jackc/pgx/v5",
    "github.com/jmoiron/sqlx",
    "github.com/aws/aws-sdk-go-v2",
    "google.golang.org/protobuf",
    "github.com/boltdb/bolt",
    "github.com/gofiber/fiber/v2",
}

POPULAR_MAVEN = {
    "org.slf4j:slf4j-api",
    "junit:junit",
    "com.fasterxml.jackson.core:jackson-databind",
    "ch.qos.logback:logback-classic",
    "com.google.guava:guava",
    "org.springframework:spring-core",
    "org.apache.commons:commons-lang3",
    "com.fasterxml.jackson.core:jackson-core",
    "org.springframework:spring-context",
    "commons-io:commons-io",
    "org.apache.logging.log4j:log4j-core",
    "org.mockito:mockito-core",
    "com.fasterxml.jackson.core:jackson-annotations",
    "org.springframework.boot:spring-boot-autoconfigure",
    "org.apache.httpcomponents:httpclient",
    "org.yaml:snakeyaml",
    "javax.servlet:javax.servlet-api",
    "com.mysql:mysql-connector-j",
    "com.google.code.gson:gson",
    "org.apache.logging.log4j:log4j-api",
    "com.squareup.okhttp3:okhttp",
    "org.apache.maven.plugins:maven-compiler-plugin",
}

POPULAR_RUBYGEMS = {
    "bundler", "aws-sdk-core", "aws-sigv4", "aws-partitions", "i18n",
    "activesupport", "rake", "jmespath", "json", "concurrent-ruby",
    "aws-eventstream", "rack", "tzinfo", "minitest", "addressable",
    "nokogiri", "faraday", "public_suffix", "diff-lcs", "rspec-core",
    "rails", "sinatra", "sidekiq", "devise", "pg", "ffi", "rest-client",
    "bootstrap-sass", "strong_password",
}

POPULAR_COMPOSER = {
    "symfony/polyfill-mbstring", "psr/log", "symfony/console",
    "symfony/http-message", "guzzlehttp/psr7", "psr/container",
    "guzzlehttp/guzzle", "symfony/finder", "nikic/php-parser",
    "symfony/service-contracts", "guzzlehttp/promises",
    "symfony/polyfill-php80", "monolog/monolog", "symfony/string",
    "psr/http-factory", "ramsey/uuid", "nesbot/carbon",
    "vlucas/phpdotenv", "phpunit/phpunit", "fakerphp/faker",
    "laravel/framework", "laravel-lang/lang",
}

POPULAR_BY_ECOSYSTEM = {
    "npm": POPULAR_NPM,
    "pypi": POPULAR_PYPI,
    "cargo": POPULAR_CARGO,
    "go": POPULAR_GO,
    "maven": POPULAR_MAVEN,
    "rubygems": POPULAR_RUBYGEMS,
    "composer": POPULAR_COMPOSER,
}

# Packages that legitimately parse env vars / config / cloud credentials (reduces FPR!)
OFFICIAL_CONFIG_AND_CLOUD_SDKS = {
    ("npm", "dotenv"),
    ("pypi", "boto3"),
    ("pypi", "botocore"),
    ("pypi", "python-dotenv"),
    ("go", "github.com/aws/aws-sdk-go-v2"),
    ("go", "github.com/spf13/viper"),
    ("rubygems", "aws-sdk-core"),
    ("rubygems", "aws-sigv4"),
    ("composer", "vlucas/phpdotenv"),
}

# Known benign native-build helpers whose standalone build hook shouldn't fail CI without secondary bad behavior
KNOWN_BENIGN_BUILD_PACKAGES = {
    ("npm", "esbuild"),
    ("npm", "node-gyp"),
    ("npm", "sharp"),
    ("npm", "prisma"),
    ("npm", "puppeteer"),
    ("cargo", "openssl-sys"),
    ("cargo", "libz-sys"),
    ("rubygems", "nokogiri"),
    ("rubygems", "pg"),
    ("rubygems", "ffi"),
    ("pypi", "numpy"),
    ("pypi", "cffi"),
    ("pypi", "pydantic-core"),
}

# Supported ecosystems metadata for API/UI
ECOSYSTEM_META = [
    {"id": "npm", "label": "npm (JS / TS)", "lockfiles": ["package-lock.json v2/v3"], "hook_risk": "preinstall / postinstall scripts", "popular_count": len(POPULAR_NPM)},
    {"id": "pypi", "label": "PyPI (Python)", "lockfiles": ["requirements.txt"], "hook_risk": "setup.py & wheel __init__.py import", "popular_count": len(POPULAR_PYPI)},
    {"id": "cargo", "label": "Cargo (Rust)", "lockfiles": ["Cargo.lock"], "hook_risk": "build.rs & proc-macro compile hooks", "popular_count": len(POPULAR_CARGO)},
    {"id": "go", "label": "Go Modules", "lockfiles": ["go.mod", "go.sum"], "hook_risk": "init() side effects & proxy tag drift", "popular_count": len(POPULAR_GO)},
    {"id": "maven", "label": "Maven (Java)", "lockfiles": ["pom.xml"], "hook_risk": "build plugins, static {} & Spring auto-config", "popular_count": len(POPULAR_MAVEN)},
    {"id": "rubygems", "label": "RubyGems", "lockfiles": ["Gemfile.lock"], "hook_risk": "extconf.rb & runtime eval patches", "popular_count": len(POPULAR_RUBYGEMS)},
    {"id": "composer", "label": "Composer (PHP)", "lockfiles": ["composer.lock"], "hook_risk": "post-install-cmd & autoload.files", "popular_count": len(POPULAR_COMPOSER)},
]
