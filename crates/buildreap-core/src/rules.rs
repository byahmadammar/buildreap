use crate::disk_usage::{join_rel_path, meta_is_reparse, win_fs_path};
use crate::model::{ArtifactCategory, RuleDescriptor};
use std::path::Path;

/// 77 verified artifact, global package cache, and AI model cache rules.
///
/// Every `ProjectArtifact` rule requires BOTH a sibling/parent anchor manifest
/// AND at least one internal tool signature marker before matching, preventing
/// false positives on generic user folders named `build`, `target`, or `bin`.
pub fn builtin_rules() -> &'static [RuleDescriptor] {
    RULES
}

static RULES: &[RuleDescriptor] = &[
    // --- Rust (3) ---
    RuleDescriptor {
        id: "rust-cargo-target",
        ecosystem: "Rust",
        display_name: "Cargo build target",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["target"],
        required_anchors: &["Cargo.toml"],
        internal_markers: &[
            "CACHEDIR.TAG",
            ".rustc_info.json",
            "debug/.fingerprint",
            "release/.fingerprint",
        ],
        default_rebuild_hint: "cargo build",
    },
    RuleDescriptor {
        id: "rust-worktree-target",
        ecosystem: "Rust",
        display_name: "Cargo worktree target",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["target"],
        required_anchors: &["Cargo.toml"],
        internal_markers: &[
            "debug/.cargo-lock",
            "release/.cargo-lock",
            "debug/deps",
            "release/deps",
        ],
        default_rebuild_hint: "cargo build",
    },
    RuleDescriptor {
        id: "rust-trunk-dist",
        ecosystem: "Rust",
        display_name: "Trunk WASM dist",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["dist"],
        required_anchors: &["Trunk.toml"],
        internal_markers: &[".stage", "index.html"],
        default_rebuild_hint: "trunk build",
    },
    // --- JavaScript / TypeScript (18) ---
    RuleDescriptor {
        id: "js-node-modules",
        ecosystem: "Node.js",
        display_name: "node_modules dependencies",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["node_modules"],
        required_anchors: &["package.json"],
        internal_markers: &[".bin", ".package-lock.json", ".modules.yaml", ".pnpm"],
        default_rebuild_hint: "npm install",
    },
    RuleDescriptor {
        id: "js-nextjs-build",
        ecosystem: "Next.js",
        display_name: "Next.js build cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".next"],
        required_anchors: &["package.json"],
        internal_markers: &[
            "BUILD_ID",
            "build-manifest.json",
            "cache",
            "server",
            "static",
        ],
        default_rebuild_hint: "npm run build",
    },
    RuleDescriptor {
        id: "js-nuxt-build",
        ecosystem: "Nuxt",
        display_name: "Nuxt build directory",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".nuxt"],
        required_anchors: &["package.json"],
        internal_markers: &["nuxt.json", "tsconfig.json", "dist", "types"],
        default_rebuild_hint: "npx nuxt prepare",
    },
    RuleDescriptor {
        id: "js-nitro-output",
        ecosystem: "Nuxt/Nitro",
        display_name: "Nitro build output",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".output"],
        required_anchors: &["package.json"],
        internal_markers: &["nitro.json", "server", "public"],
        default_rebuild_hint: "npm run build",
    },
    RuleDescriptor {
        id: "js-turbo-cache",
        ecosystem: "Turborepo",
        display_name: "Turborepo cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".turbo"],
        required_anchors: &["turbo.json", "package.json"],
        internal_markers: &["cache", "cookies", "daemon", "runs"],
        default_rebuild_hint: "npx turbo build",
    },
    RuleDescriptor {
        id: "js-vite-cache",
        ecosystem: "Vite",
        display_name: "Vite dependency cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".vite"],
        required_anchors: &["package.json"],
        internal_markers: &["deps", "deps_temp", "_metadata.json"],
        default_rebuild_hint: "npm run dev",
    },
    RuleDescriptor {
        id: "js-parcel-cache",
        ecosystem: "Parcel",
        display_name: "Parcel build cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".parcel-cache"],
        required_anchors: &["package.json"],
        internal_markers: &["cache", "lock"],
        default_rebuild_hint: "npx parcel build",
    },
    RuleDescriptor {
        id: "js-svelte-kit",
        ecosystem: "SvelteKit",
        display_name: "SvelteKit generated output",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".svelte-kit"],
        required_anchors: &["package.json"],
        internal_markers: &["output", "generated", "types", "tsconfig.json"],
        default_rebuild_hint: "npx svelte-kit sync",
    },
    RuleDescriptor {
        id: "js-astro-cache",
        ecosystem: "Astro",
        display_name: "Astro generated cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".astro"],
        required_anchors: &["package.json"],
        internal_markers: &[
            "types.d.ts",
            "collections",
            "data-store.json",
            "settings.json",
        ],
        default_rebuild_hint: "npx astro sync",
    },
    RuleDescriptor {
        id: "js-angular-cache",
        ecosystem: "Angular",
        display_name: "Angular CLI cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".angular"],
        required_anchors: &["angular.json", "package.json"],
        internal_markers: &["cache"],
        default_rebuild_hint: "npx ng build",
    },
    RuleDescriptor {
        id: "js-docusaurus-cache",
        ecosystem: "Docusaurus",
        display_name: "Docusaurus build cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".docusaurus"],
        required_anchors: &["package.json"],
        internal_markers: &[
            "registry.js",
            "routes.js",
            "docusaurus.config.mjs",
            "client-modules.js",
        ],
        default_rebuild_hint: "npm run build",
    },
    RuleDescriptor {
        id: "js-expo-cache",
        ecosystem: "Expo",
        display_name: "Expo local cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".expo"],
        required_anchors: &["package.json"],
        internal_markers: &["devices.json", "settings.json", "types", "web", "metro"],
        default_rebuild_hint: "npx expo start",
    },
    RuleDescriptor {
        id: "js-dist-bundle",
        ecosystem: "Node.js",
        display_name: "JS/TS dist bundle",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["dist"],
        required_anchors: &[
            "package.json",
            "tsconfig.json",
            "vite.config.ts",
            "vite.config.js",
        ],
        internal_markers: &[
            "index.js",
            "index.mjs",
            "index.d.ts",
            "assets",
            "manifest.json",
        ],
        default_rebuild_hint: "npm run build",
    },
    RuleDescriptor {
        id: "js-nx-cache",
        ecosystem: "Nx",
        display_name: "Nx workspace cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".nx"],
        required_anchors: &["nx.json", "package.json"],
        internal_markers: &["cache", "workspace-data"],
        default_rebuild_hint: "npx nx run-many -t build",
    },
    RuleDescriptor {
        id: "js-webpack-cache",
        ecosystem: "Webpack",
        display_name: "Webpack cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".webpack"],
        required_anchors: &["package.json"],
        internal_markers: &["cache", "main", "renderer"],
        default_rebuild_hint: "npm run build",
    },
    RuleDescriptor {
        id: "js-storybook-static",
        ecosystem: "Storybook",
        display_name: "Storybook static output",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["storybook-static"],
        required_anchors: &["package.json"],
        internal_markers: &["index.json", "stories.json", "iframe.html"],
        default_rebuild_hint: "npm run build-storybook",
    },
    RuleDescriptor {
        id: "js-vercel-output",
        ecosystem: "Vercel",
        display_name: "Vercel local build output",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".vercel"],
        required_anchors: &["package.json", "vercel.json"],
        internal_markers: &["output", "project.json"],
        default_rebuild_hint: "vercel build",
    },
    RuleDescriptor {
        id: "js-remix-cache",
        ecosystem: "Remix",
        display_name: "Remix build cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".cache"],
        required_anchors: &["remix.config.js", "remix.config.ts"],
        internal_markers: &["remix", "esbuild"],
        default_rebuild_hint: "npm run build",
    },
    // --- Python (9) ---
    RuleDescriptor {
        id: "py-venv-dot",
        ecosystem: "Python",
        display_name: "Python virtualenv (.venv)",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".venv"],
        required_anchors: &[
            "pyproject.toml",
            "requirements.txt",
            "uv.lock",
            "poetry.lock",
            "Pipfile",
            "setup.py",
            "setup.cfg",
        ],
        internal_markers: &["pyvenv.cfg", "Scripts/python.exe", "bin/python"],
        default_rebuild_hint: "uv sync",
    },
    RuleDescriptor {
        id: "py-venv-plain",
        ecosystem: "Python",
        display_name: "Python virtualenv (venv)",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["venv"],
        required_anchors: &[
            "pyproject.toml",
            "requirements.txt",
            "uv.lock",
            "poetry.lock",
            "Pipfile",
            "setup.py",
            "setup.cfg",
        ],
        internal_markers: &["pyvenv.cfg", "Scripts/python.exe", "bin/python"],
        default_rebuild_hint: "python -m venv venv && pip install -r requirements.txt",
    },
    RuleDescriptor {
        id: "py-pycache",
        ecosystem: "Python",
        display_name: "Python bytecode cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["__pycache__"],
        required_anchors: &["*.py", "pyproject.toml", "requirements.txt"],
        internal_markers: &["*.pyc", "*.pyo"],
        default_rebuild_hint: "python -m compileall .",
    },
    RuleDescriptor {
        id: "py-pytest-cache",
        ecosystem: "Python",
        display_name: "pytest cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".pytest_cache"],
        required_anchors: &[
            "pyproject.toml",
            "pytest.ini",
            "requirements.txt",
            "setup.cfg",
            "*.py",
        ],
        internal_markers: &["CACHEDIR.TAG", "README.md", "v/cache"],
        default_rebuild_hint: "pytest",
    },
    RuleDescriptor {
        id: "py-mypy-cache",
        ecosystem: "Python",
        display_name: "mypy type cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".mypy_cache"],
        required_anchors: &["pyproject.toml", "mypy.ini", "setup.cfg"],
        internal_markers: &["CACHEDIR.TAG", "missing_stubs"],
        default_rebuild_hint: "mypy .",
    },
    RuleDescriptor {
        id: "py-ruff-cache",
        ecosystem: "Python",
        display_name: "Ruff lint cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".ruff_cache"],
        required_anchors: &["pyproject.toml", "ruff.toml", ".ruff.toml"],
        internal_markers: &["CACHEDIR.TAG"],
        default_rebuild_hint: "ruff check .",
    },
    RuleDescriptor {
        id: "py-tox",
        ecosystem: "Python",
        display_name: "tox environments",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".tox"],
        required_anchors: &["tox.ini", "pyproject.toml"],
        internal_markers: &[".tox-info.json", "log", ".pkg"],
        default_rebuild_hint: "tox",
    },
    RuleDescriptor {
        id: "py-nox",
        ecosystem: "Python",
        display_name: "nox environments",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".nox"],
        required_anchors: &["noxfile.py", "pyproject.toml"],
        internal_markers: &["pyvenv.cfg", "Scripts", "bin"],
        default_rebuild_hint: "nox",
    },
    RuleDescriptor {
        id: "py-ipynb-checkpoints",
        ecosystem: "Jupyter",
        display_name: "Jupyter checkpoints",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".ipynb_checkpoints"],
        required_anchors: &["*.ipynb", "pyproject.toml"],
        internal_markers: &["*.ipynb"],
        default_rebuild_hint: "jupyter notebook",
    },
    // --- .NET / Visual Studio (3) ---
    RuleDescriptor {
        id: "dotnet-bin",
        ecosystem: ".NET",
        display_name: ".NET bin output",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["bin"],
        required_anchors: &["*.csproj", "*.fsproj", "*.vbproj", "*.sln"],
        internal_markers: &["Debug", "Release", "*.dll", "*.exe", "*.deps.json"],
        default_rebuild_hint: "dotnet build",
    },
    RuleDescriptor {
        id: "dotnet-obj",
        ecosystem: ".NET",
        display_name: ".NET obj intermediates",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["obj"],
        required_anchors: &["*.csproj", "*.fsproj", "*.vbproj", "*.sln"],
        internal_markers: &[
            "project.assets.json",
            "project.nuget.cache",
            "Debug",
            "Release",
            "*.nuget.dgspec.json",
        ],
        default_rebuild_hint: "dotnet restore && dotnet build",
    },
    RuleDescriptor {
        id: "dotnet-vs-cache",
        ecosystem: "Visual Studio",
        display_name: "Visual Studio .vs cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".vs"],
        required_anchors: &["*.sln", "*.slnx", "*.csproj", "*.vcxproj"],
        internal_markers: &[
            "v17",
            "v16",
            "slnx.sqlite",
            "FileContentIndex",
            "DesignTimeBuild",
        ],
        default_rebuild_hint: "devenv",
    },
    // --- JVM: Gradle / Maven / SBT (4) ---
    RuleDescriptor {
        id: "jvm-gradle-cache",
        ecosystem: "Gradle",
        display_name: "Gradle project cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".gradle"],
        required_anchors: &[
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
        ],
        internal_markers: &[
            "vcs-1",
            "buildOutputCleanup",
            "configuration-cache",
            "checksums",
        ],
        default_rebuild_hint: "./gradlew build",
    },
    RuleDescriptor {
        id: "jvm-gradle-build",
        ecosystem: "Gradle",
        display_name: "Gradle build output",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["build"],
        required_anchors: &[
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
        ],
        internal_markers: &[
            "classes",
            "libs",
            "tmp",
            "generated",
            "intermediates",
            "outputs",
        ],
        default_rebuild_hint: "./gradlew build",
    },
    RuleDescriptor {
        id: "jvm-maven-target",
        ecosystem: "Maven",
        display_name: "Maven target output",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["target"],
        required_anchors: &["pom.xml"],
        internal_markers: &[
            "classes",
            "maven-status",
            "maven-archiver",
            "surefire-reports",
            "test-classes",
        ],
        default_rebuild_hint: "mvn compile",
    },
    RuleDescriptor {
        id: "jvm-sbt-target",
        ecosystem: "SBT",
        display_name: "SBT target output",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["target"],
        required_anchors: &["build.sbt"],
        internal_markers: &[
            "streams",
            "scala-*",
            "task-temp-directory",
            "resolution-cache",
        ],
        default_rebuild_hint: "sbt compile",
    },
    // --- C / C++ / CMake / Bazel / Meson (6) ---
    RuleDescriptor {
        id: "cpp-cmake-files",
        ecosystem: "CMake",
        display_name: "CMakeFiles directory",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["CMakeFiles"],
        required_anchors: &["CMakeCache.txt", "CMakeLists.txt"],
        internal_markers: &[
            "CMakeOutput.log",
            "CMakeConfigureLog.yaml",
            "TargetDirectories.txt",
            "rules.ninja",
        ],
        default_rebuild_hint: "cmake --build .",
    },
    RuleDescriptor {
        id: "cpp-cmake-build",
        ecosystem: "CMake",
        display_name: "CMake build directory",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["build", "out", "cmake-build-debug", "cmake-build-release"],
        required_anchors: &["CMakeLists.txt"],
        internal_markers: &["CMakeCache.txt"],
        default_rebuild_hint: "cmake -B build && cmake --build build",
    },
    RuleDescriptor {
        id: "cpp-vcpkg-installed",
        ecosystem: "vcpkg",
        display_name: "vcpkg installed packages",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["vcpkg_installed"],
        required_anchors: &["vcpkg.json", "CMakeLists.txt"],
        internal_markers: &["vcpkg", "x64-windows", "x64-linux", "arm64-osx"],
        default_rebuild_hint: "vcpkg install",
    },
    RuleDescriptor {
        id: "cpp-clangd-cache",
        ecosystem: "clangd",
        display_name: "clangd index cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".cache"],
        required_anchors: &["compile_commands.json", "CMakeLists.txt"],
        internal_markers: &["clangd/index", "clangd"],
        default_rebuild_hint: "clangd",
    },
    RuleDescriptor {
        id: "cpp-meson-build",
        ecosystem: "Meson",
        display_name: "Meson build directory",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["build", "builddir"],
        required_anchors: &["meson.build"],
        internal_markers: &["meson-private", "meson-info", "build.ninja"],
        default_rebuild_hint: "meson setup build && meson compile -C build",
    },
    RuleDescriptor {
        id: "cpp-bazel-out",
        ecosystem: "Bazel",
        display_name: "Bazel output base",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["bazel-out"],
        required_anchors: &[
            "WORKSPACE",
            "WORKSPACE.bazel",
            "MODULE.bazel",
            "BUILD",
            "BUILD.bazel",
        ],
        internal_markers: &["_tmp", "stable-status.txt", "volatile-status.txt"],
        default_rebuild_hint: "bazel build //...",
    },
    // --- Dart / Flutter (2) ---
    RuleDescriptor {
        id: "flutter-dart-tool",
        ecosystem: "Dart/Flutter",
        display_name: "Dart tool cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".dart_tool"],
        required_anchors: &["pubspec.yaml"],
        internal_markers: &["package_config.json", "flutter_build", "dartpad"],
        default_rebuild_hint: "dart pub get",
    },
    RuleDescriptor {
        id: "flutter-build",
        ecosystem: "Flutter",
        display_name: "Flutter build output",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["build"],
        required_anchors: &["pubspec.yaml"],
        internal_markers: &["flutter_assets", "app", "windows", "web", "kernel_snapshot"],
        default_rebuild_hint: "flutter build",
    },
    // --- Go, PHP, Zig, Elixir, Ruby (6) ---
    RuleDescriptor {
        id: "go-vendor",
        ecosystem: "Go",
        display_name: "Go vendor directory",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["vendor"],
        required_anchors: &["go.mod"],
        internal_markers: &["modules.txt"],
        default_rebuild_hint: "go mod vendor",
    },
    RuleDescriptor {
        id: "php-composer-vendor",
        ecosystem: "PHP",
        display_name: "Composer vendor packages",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["vendor"],
        required_anchors: &["composer.json"],
        internal_markers: &["autoload.php", "composer/installed.json"],
        default_rebuild_hint: "composer install",
    },
    RuleDescriptor {
        id: "zig-cache",
        ecosystem: "Zig",
        display_name: "Zig local cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".zig-cache", "zig-cache"],
        required_anchors: &["build.zig"],
        internal_markers: &["o", "h", "z", "tmp"],
        default_rebuild_hint: "zig build",
    },
    RuleDescriptor {
        id: "zig-out",
        ecosystem: "Zig",
        display_name: "Zig build output",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["zig-out"],
        required_anchors: &["build.zig"],
        internal_markers: &["bin", "lib", "include"],
        default_rebuild_hint: "zig build",
    },
    RuleDescriptor {
        id: "elixir-build",
        ecosystem: "Elixir",
        display_name: "Mix _build output",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["_build"],
        required_anchors: &["mix.exs"],
        internal_markers: &["dev", "test", "prod"],
        default_rebuild_hint: "mix compile",
    },
    RuleDescriptor {
        id: "elixir-deps",
        ecosystem: "Elixir",
        display_name: "Mix deps directory",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["deps"],
        required_anchors: &["mix.exs"],
        internal_markers: &[".hex", "mix.exs"],
        default_rebuild_hint: "mix deps.get",
    },
    RuleDescriptor {
        id: "ruby-bundle-vendor",
        ecosystem: "Ruby",
        display_name: "Bundler vendor/bundle",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["bundle"],
        required_anchors: &["Gemfile"],
        internal_markers: &["ruby", "config"],
        default_rebuild_hint: "bundle install",
    },
    // --- Game Engines: Unity / Unreal / Godot (7) ---
    RuleDescriptor {
        id: "unity-library",
        ecosystem: "Unity",
        display_name: "Unity Library cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["Library"],
        required_anchors: &["ProjectSettings/ProjectVersion.txt", "Assets"],
        internal_markers: &[
            "ArtifactDB",
            "Bee",
            "ScriptAssemblies",
            "PackageCache",
            "ShaderCache",
        ],
        default_rebuild_hint: "Open project in Unity Hub",
    },
    RuleDescriptor {
        id: "unity-temp",
        ecosystem: "Unity",
        display_name: "Unity Temp directory",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["Temp"],
        required_anchors: &["ProjectSettings/ProjectVersion.txt", "Assets"],
        internal_markers: &["UnityLockfile", "ProcessJobs", "StagingArea", "obj"],
        default_rebuild_hint: "Open project in Unity Hub",
    },
    RuleDescriptor {
        id: "unity-logs",
        ecosystem: "Unity",
        display_name: "Unity Logs directory",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["Logs"],
        required_anchors: &["ProjectSettings/ProjectVersion.txt", "Assets"],
        internal_markers: &[
            "Packages-Update.log",
            "AssetImportWorker0.log",
            "shadercompiler-UnityShaderCompiler.exe0.log",
        ],
        default_rebuild_hint: "Regenerated automatically on launch",
    },
    RuleDescriptor {
        id: "unreal-intermediate",
        ecosystem: "Unreal",
        display_name: "Unreal Intermediate cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["Intermediate"],
        required_anchors: &["*.uproject"],
        internal_markers: &[
            "Build",
            "ProjectFiles",
            "ShaderAutogen",
            "CachedAssetRegistry.bin",
        ],
        default_rebuild_hint: "Generate Visual Studio project files",
    },
    RuleDescriptor {
        id: "unreal-saved",
        ecosystem: "Unreal",
        display_name: "Unreal Saved cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["Saved"],
        required_anchors: &["*.uproject"],
        internal_markers: &["Logs", "Crashes", "ShaderDebugInfo", "Autosaves", "Config"],
        default_rebuild_hint: "Regenerated automatically in Unreal Editor",
    },
    RuleDescriptor {
        id: "unreal-ddc",
        ecosystem: "Unreal",
        display_name: "Unreal DerivedDataCache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &["DerivedDataCache"],
        required_anchors: &["*.uproject"],
        internal_markers: &["VT", "DDC", "Compressed.ddp", "Boot.ddc"],
        default_rebuild_hint: "Regenerated on Unreal Editor launch",
    },
    RuleDescriptor {
        id: "godot-cache",
        ecosystem: "Godot",
        display_name: "Godot .godot cache",
        category: ArtifactCategory::ProjectArtifact,
        target_dir_names: &[".godot"],
        required_anchors: &["project.godot"],
        internal_markers: &["imported", "editor", "shader_cache", "uid_cache.bin"],
        default_rebuild_hint: "godot --headless --import",
    },
    // --- Global Package Caches (10) ---
    RuleDescriptor {
        id: "global-uv-cache",
        ecosystem: "uv",
        display_name: "uv global cache",
        category: ArtifactCategory::GlobalPackageCache,
        target_dir_names: &["cache", "uv"],
        required_anchors: &["uv", ".cache"],
        internal_markers: &[
            "CACHEDIR.TAG",
            "archive-v*",
            "wheels-v*",
            "simple-v*",
            "sdists-v*",
            "builds-v*",
        ],
        default_rebuild_hint: "uv sync",
    },
    RuleDescriptor {
        id: "global-pip-cache",
        ecosystem: "pip",
        display_name: "pip global cache",
        category: ArtifactCategory::GlobalPackageCache,
        target_dir_names: &["cache", "Cache"],
        required_anchors: &["pip"],
        internal_markers: &["http", "http-v2", "wheels", "selfcheck"],
        default_rebuild_hint: "pip install -r requirements.txt",
    },
    RuleDescriptor {
        id: "global-npm-cache",
        ecosystem: "npm",
        display_name: "npm global cache",
        category: ArtifactCategory::GlobalPackageCache,
        target_dir_names: &["npm-cache", ".npm"],
        required_anchors: &[],
        internal_markers: &["_cacache", "_npx"],
        default_rebuild_hint: "npm install",
    },
    RuleDescriptor {
        id: "global-pnpm-store",
        ecosystem: "pnpm",
        display_name: "pnpm content-addressable store",
        category: ArtifactCategory::GlobalPackageCache,
        target_dir_names: &["store"],
        required_anchors: &["pnpm"],
        internal_markers: &["v3", "v10", "files", "index"],
        default_rebuild_hint: "pnpm install",
    },
    RuleDescriptor {
        id: "global-yarn-cache",
        ecosystem: "Yarn",
        display_name: "Yarn global cache",
        category: ArtifactCategory::GlobalPackageCache,
        target_dir_names: &["Cache", "yarn"],
        required_anchors: &[],
        internal_markers: &["v6", "v4", "berry", "npm-*"],
        default_rebuild_hint: "yarn install",
    },
    RuleDescriptor {
        id: "global-cargo-registry",
        ecosystem: "Cargo",
        display_name: "Cargo registry cache",
        category: ArtifactCategory::GlobalPackageCache,
        target_dir_names: &["cache", "src"],
        required_anchors: &["registry"],
        internal_markers: &["index.crates.io-*", "github.com-*"],
        default_rebuild_hint: "cargo fetch",
    },
    RuleDescriptor {
        id: "global-cargo-git",
        ecosystem: "Cargo",
        display_name: "Cargo git checkout cache",
        category: ArtifactCategory::GlobalPackageCache,
        target_dir_names: &["git"],
        required_anchors: &[".cargo", "cargo"],
        internal_markers: &["checkouts", "db", "CACHEDIR.TAG"],
        default_rebuild_hint: "cargo fetch",
    },
    RuleDescriptor {
        id: "global-nuget-packages",
        ecosystem: "NuGet",
        display_name: "NuGet global packages",
        category: ArtifactCategory::GlobalPackageCache,
        target_dir_names: &["packages"],
        required_anchors: &[".nuget", "NuGet"],
        internal_markers: &["microsoft.*", "system.*", "newtonsoft.*"],
        default_rebuild_hint: "dotnet restore",
    },
    RuleDescriptor {
        id: "global-gradle-caches",
        ecosystem: "Gradle",
        display_name: "Gradle global caches",
        category: ArtifactCategory::GlobalPackageCache,
        target_dir_names: &["caches"],
        required_anchors: &[".gradle"],
        internal_markers: &["modules-2", "jars-9", "transforms-3", "transforms-4"],
        default_rebuild_hint: "./gradlew build",
    },
    RuleDescriptor {
        id: "global-playwright-browsers",
        ecosystem: "Playwright",
        display_name: "Playwright browser cache",
        category: ArtifactCategory::GlobalPackageCache,
        target_dir_names: &["ms-playwright"],
        required_anchors: &[],
        internal_markers: &["chromium-*", "firefox-*", "webkit-*", "ffmpeg-*"],
        default_rebuild_hint: "npx playwright install",
    },
    RuleDescriptor {
        id: "global-bun-cache",
        ecosystem: "Bun",
        display_name: "Bun global install cache",
        category: ArtifactCategory::GlobalPackageCache,
        target_dir_names: &["cache"],
        required_anchors: &[".bun"],
        internal_markers: &["@*", "*.npm", "bun.lock"],
        default_rebuild_hint: "bun install",
    },
    RuleDescriptor {
        id: "global-go-build-cache",
        ecosystem: "Go",
        display_name: "Go build cache",
        category: ArtifactCategory::GlobalPackageCache,
        target_dir_names: &["go-build"],
        required_anchors: &[],
        internal_markers: &["README", "trim.txt", "00"],
        default_rebuild_hint: "go build ./...",
    },
    // --- AI Model Caches (6) ---
    RuleDescriptor {
        id: "ai-huggingface-model",
        ecosystem: "HuggingFace",
        display_name: "HuggingFace hub model cache",
        category: ArtifactCategory::AiModelCache,
        target_dir_names: &["models--*", "datasets--*", "spaces--*"],
        required_anchors: &[],
        internal_markers: &["blobs", "snapshots", "refs"],
        default_rebuild_hint: "Re-downloaded automatically by huggingface_hub",
    },
    RuleDescriptor {
        id: "ai-huggingface-xet",
        ecosystem: "HuggingFace",
        display_name: "HuggingFace Xet chunk cache",
        category: ArtifactCategory::AiModelCache,
        target_dir_names: &["xet"],
        required_anchors: &["huggingface"],
        internal_markers: &["chunk-cache", "staging", "logs"],
        default_rebuild_hint: "Re-downloaded automatically by huggingface_hub",
    },
    RuleDescriptor {
        id: "ai-ollama-models",
        ecosystem: "Ollama",
        display_name: "Ollama model store",
        category: ArtifactCategory::AiModelCache,
        target_dir_names: &["models"],
        required_anchors: &["ollama"],
        internal_markers: &["manifests", "blobs"],
        default_rebuild_hint: "ollama pull <model>",
    },
    RuleDescriptor {
        id: "ai-lm-studio-gguf",
        ecosystem: "LM Studio",
        display_name: "LM Studio GGUF model",
        category: ArtifactCategory::AiModelCache,
        target_dir_names: &["*"],
        required_anchors: &[],
        internal_markers: &["*.gguf"],
        default_rebuild_hint: "Re-download in LM Studio",
    },
    RuleDescriptor {
        id: "ai-pytorch-whisper",
        ecosystem: "PyTorch",
        display_name: "PyTorch / Whisper model cache",
        category: ArtifactCategory::AiModelCache,
        target_dir_names: &["torch", "whisper", "sentence_transformers"],
        required_anchors: &[],
        internal_markers: &["hub", "checkpoints", "*.pt", "*.pth", "models--*"],
        default_rebuild_hint: "Re-downloaded automatically on next model load",
    },
    RuleDescriptor {
        id: "ai-agent-scratch-cache",
        ecosystem: "AI Agent",
        display_name: "Stale AI agent cache/sandbox",
        category: ArtifactCategory::AiModelCache,
        target_dir_names: &["cache", "tmp", "browser_sandbox"],
        required_anchors: &["claude-code", ".claude", ".cursor", ".codex", "antigravity"],
        internal_markers: &["*.json", "*.log", "tmp", "cache", "Default"],
        default_rebuild_hint: "Recreated automatically by agent runtime",
    },
];

/// Case-insensitive filename match helper (Windows-safe).
pub fn name_eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Match a filename against an exact name or simple glob pattern (`prefix*`, `*suffix`, `*mid*`).
/// UTF-8 safe: never slices strings at invalid byte boundaries on multi-byte filenames.
pub fn pattern_matches_ci(name: &str, pattern: &str) -> bool {
    if let Some(inner) = pattern.strip_prefix('*').and_then(|s| s.strip_suffix('*')) {
        !inner.is_empty()
            && name
                .to_ascii_lowercase()
                .contains(&inner.to_ascii_lowercase())
    } else if let Some(suffix) = pattern.strip_prefix('*') {
        name.len()
            .checked_sub(suffix.len())
            .and_then(|start| name.get(start..))
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
    } else if let Some(prefix) = pattern.strip_suffix('*') {
        name.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    } else {
        name.eq_ignore_ascii_case(pattern)
    }
}

/// Check if a path exists without following symlinks/junctions (rejects reparse points),
/// and matches the expected anchor kind (`Assets` must be a directory; all manifest anchors
/// must be regular files, matching `verify_anchor_still_present` in `buildreap-engine`).
fn anchor_matches_kind(path: &Path, expect_dir: bool) -> bool {
    std::fs::symlink_metadata(win_fs_path(path)).is_ok_and(|meta| {
        !meta_is_reparse(&meta)
            && if expect_dir {
                meta.is_dir()
            } else {
                meta.is_file()
            }
    })
}

/// Check if a path exists without following symlinks/junctions (rejects reparse points).
fn exists_non_reparse(path: &Path) -> bool {
    std::fs::symlink_metadata(win_fs_path(path)).is_ok_and(|meta| !meta_is_reparse(&meta))
}

/// Check if a sibling/parent anchor exists relative to `parent_dir` (never following reparse points).
/// Returns the matched anchor proof string (e.g. `"Cargo.toml"`).
pub fn find_matching_anchor(parent_dir: &Path, anchors: &[&str]) -> Option<String> {
    if anchors.is_empty() {
        return None;
    }

    // Check exact relative paths first (handles `ProjectSettings/ProjectVersion.txt`, `Assets`, etc.).
    let mut has_glob = false;
    for anchor in anchors {
        if anchor.contains('*') {
            has_glob = true;
            continue;
        }
        let p = join_rel_path(parent_dir, anchor);
        // Reject intermediate reparse directory on subpath anchors (e.g. ProjectSettings).
        if anchor.contains('/') || anchor.contains('\\') {
            if let Some(sub_parent) = p.parent() {
                if sub_parent != parent_dir && !exists_non_reparse(sub_parent) {
                    continue;
                }
            }
        }
        let expect_dir = anchor.eq_ignore_ascii_case("Assets");
        if anchor_matches_kind(&p, expect_dir) {
            return Some((*anchor).to_string());
        }
    }

    if !has_glob {
        return None;
    }

    // Scan parent directory entries once for wildcard anchors like `*.csproj`, `*.sln`, `*.uproject`.
    let entries = std::fs::read_dir(win_fs_path(parent_dir)).ok()?;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta_is_reparse(&meta) || !meta.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        for anchor in anchors {
            if anchor.contains('*') && pattern_matches_ci(&name, anchor) {
                return Some(name.into_owned());
            }
        }
    }
    None
}

/// Check if any internal signature marker exists inside `dir` (never following reparse points).
/// Returns the matched marker string (e.g. `"CACHEDIR.TAG"` or `"debug/.fingerprint"`).
pub fn find_matching_marker(dir: &Path, markers: &[&str]) -> Option<String> {
    if markers.is_empty() {
        return None;
    }

    let mut has_glob = false;
    for marker in markers {
        if marker.contains('*') {
            has_glob = true;
            continue;
        }
        let p = join_rel_path(dir, marker);
        if marker.contains('/') || marker.contains('\\') {
            if let Some(sub_parent) = p.parent() {
                if sub_parent != dir && !exists_non_reparse(sub_parent) {
                    continue;
                }
            }
        }
        if exists_non_reparse(&p) {
            return Some((*marker).to_string());
        }
    }

    if !has_glob {
        return None;
    }

    let entries = std::fs::read_dir(win_fs_path(dir)).ok()?;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta_is_reparse(&meta) {
            continue;
        }
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        for marker in markers {
            if marker.contains('*') && pattern_matches_ci(&name, marker) {
                return Some(name.into_owned());
            }
        }
    }
    None
}

/// Fast O(1) pre-filter checking whether `dir_name` matches ANY `ProjectArtifact` rule target.
/// Rejects 99%+ of non-artifact directories (`src`, `docs`, `components`, etc.) without looping over rules.
pub fn is_known_project_target_dir(dir_name: &str) -> bool {
    let lower = dir_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "target"
            | "dist"
            | "node_modules"
            | ".next"
            | ".nuxt"
            | ".output"
            | ".turbo"
            | ".vite"
            | ".parcel-cache"
            | ".svelte-kit"
            | ".astro"
            | ".angular"
            | ".docusaurus"
            | ".expo"
            | ".nx"
            | ".webpack"
            | "storybook-static"
            | ".vercel"
            | ".cache"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".tox"
            | ".nox"
            | ".ipynb_checkpoints"
            | "bin"
            | "obj"
            | ".vs"
            | ".gradle"
            | "build"
            | "cmakefiles"
            | "out"
            | "cmake-build-debug"
            | "cmake-build-release"
            | "vcpkg_installed"
            | "builddir"
            | "bazel-out"
            | ".dart_tool"
            | "vendor"
            | ".zig-cache"
            | "zig-cache"
            | "zig-out"
            | "_build"
            | "deps"
            | "bundle"
            | "library"
            | "temp"
            | "logs"
            | "intermediate"
            | "saved"
            | "deriveddatacache"
            | ".godot"
    )
}

/// Attempt to match `dir` against `ProjectArtifact` rules only.
/// Strictly requires:
///   1. dir name matches rule's `target_dir_names`
///   2. sibling anchor exists in `parent_dir` (for `ruby-bundle-vendor`, also checks grandparent!)
///   3. internal marker exists inside `dir`
pub fn match_project_rule(
    dir: &Path,
    dir_name: &str,
) -> Option<(&'static RuleDescriptor, PathBufHolder, String)> {
    if !is_known_project_target_dir(dir_name) {
        return None;
    }
    let parent = dir.parent()?;

    for rule in RULES {
        if rule.category != ArtifactCategory::ProjectArtifact {
            continue;
        }
        if !rule
            .target_dir_names
            .iter()
            .any(|target| name_eq_ci(dir_name, target))
        {
            continue;
        }

        // Special case: Ruby `vendor/bundle` lives one level deeper than `Gemfile`.
        let anchor_dir = if rule.id == "ruby-bundle-vendor" {
            let Some(parent_name) = parent.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name_eq_ci(parent_name, "vendor") {
                continue;
            }
            match parent.parent() {
                Some(gp) => gp,
                None => continue,
            }
        } else {
            parent
        };

        let Some(anchor) = find_matching_anchor(anchor_dir, rule.required_anchors) else {
            continue;
        };

        // Guard against matching `target` inside a Rust workspace when another rule also applies;
        // check internal marker strictly inside `dir`.
        let Some(marker) = find_matching_marker(dir, rule.internal_markers) else {
            continue;
        };

        let proof = format!("anchor: {} + marker: {}/{}", anchor, dir_name, marker);
        return Some((rule, PathBufHolder(anchor_dir.to_path_buf()), proof));
    }
    None
}

/// Match a reparse-point root (symlink/NTFS junction) using ONLY its directory name and sibling
/// project anchor — NEVER traversing into or reading inside the reparse point itself!
pub fn match_project_rule_anchor_only(
    dir: &Path,
    dir_name: &str,
) -> Option<(&'static RuleDescriptor, PathBufHolder, String)> {
    if !is_known_project_target_dir(dir_name) {
        return None;
    }
    let parent = dir.parent()?;

    for rule in RULES {
        if rule.category != ArtifactCategory::ProjectArtifact {
            continue;
        }
        if !rule
            .target_dir_names
            .iter()
            .any(|target| name_eq_ci(dir_name, target))
        {
            continue;
        }

        let anchor_dir = if rule.id == "ruby-bundle-vendor" {
            let Some(parent_name) = parent.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name_eq_ci(parent_name, "vendor") {
                continue;
            }
            match parent.parent() {
                Some(gp) => gp,
                None => continue,
            }
        } else {
            parent
        };

        let Some(anchor) = find_matching_anchor(anchor_dir, rule.required_anchors) else {
            continue;
        };

        let proof = format!(
            "anchor: {} + marker: {}/<reparse-root-not-traversed>",
            anchor, dir_name
        );
        return Some((rule, PathBufHolder(anchor_dir.to_path_buf()), proof));
    }
    None
}

pub struct PathBufHolder(pub std::path::PathBuf);

/// Verify on disk that `dir` is a non-reparse directory inside a non-reparse project directory
/// that strictly satisfies a built-in `ProjectArtifact` rule (both sibling/parent manifest
/// anchor AND internal tool signature marker).
pub fn matches_verified_project_artifact(dir: &Path) -> bool {
    let Some(dir_name) = dir.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !is_known_project_target_dir(dir_name) {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(win_fs_path(dir)) else {
        return false;
    };
    if meta_is_reparse(&meta) || !meta.is_dir() {
        return false;
    }
    let Some(parent) = dir.parent() else {
        return false;
    };
    let Ok(pmeta) = std::fs::symlink_metadata(win_fs_path(parent)) else {
        return false;
    };
    if meta_is_reparse(&pmeta) || !pmeta.is_dir() {
        return false;
    }
    match_project_rule(dir, dir_name).is_some()
}
