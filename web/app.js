(() => {
  const state = {
    projectId: null,
    analysis: null,
    buildId: null,
    pollTimer: null,
    kaValidated: false,
    images: {
      exe_icon: "",
      app_logo: "",
      login_logo: "",
      splash_logo: "",
    },
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg, type = "info") {
    const stack = $("toastStack");
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  // Dropdown & File Upload Wiring
  const addBtn = $("addProjectBtn");
  const menu = $("addProjectMenu");

  addBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    menu.classList.toggle("hidden");
  });

  document.addEventListener("click", () => menu.classList.add("hidden"));

  $("optFolder").addEventListener("click", () => { menu.classList.add("hidden"); $("folderInput").click(); });
  $("optZip").addEventListener("click", () => { menu.classList.add("hidden"); $("zipInput").click(); });
  $("optSingle").addEventListener("click", () => { menu.classList.add("hidden"); $("singleInput").click(); });

  $("optSampleCpp").addEventListener("click", () => { menu.classList.add("hidden"); loadSample("cpp"); });
  $("optSampleCs").addEventListener("click", () => { menu.classList.add("hidden"); loadSample("csharp"); });

  $("folderInput").addEventListener("change", (e) => {
    if (e.target.files.length) uploadFiles(Array.from(e.target.files));
    e.target.value = "";
  });

  $("zipInput").addEventListener("change", (e) => {
    if (e.target.files.length) uploadZip(e.target.files[0]);
    e.target.value = "";
  });

  $("singleInput").addEventListener("change", (e) => {
    if (e.target.files.length) {
      const f = e.target.files[0];
      if (f.name.toLowerCase().endsWith(".zip")) uploadZip(f);
      else uploadFiles([f]);
    }
    e.target.value = "";
  });

  // Drag & Drop support
  const dropZone = $("dropZone");
  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("drag-over");
  });
  dropZone.addEventListener("dragleave", () => dropZone.classList.remove("drag-over"));
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("drag-over");
    const files = Array.from(e.dataTransfer.files || []);
    if (!files.length) return;
    if (files.length === 1 && files[0].name.toLowerCase().endsWith(".zip")) {
      uploadZip(files[0]);
    } else {
      uploadFiles(files);
    }
  });

  async function uploadFiles(files) {
    const fd = new FormData();
    if (state.projectId) fd.append("prev_project_id", state.projectId);
    const ignoredDirs = /[/\\](\.git|node_modules|bin|obj|build|cmake_build|\.gradle|\.cxx|\.idea|\.vs|__pycache__|x64|Debug|Release|dist|out|captures|examples|docs)[/\\]/i;
    const isMulti = files.length > 1;
    const ignoredExts = /\.(obj|pdb|ilk|pch|idb|ipch|tlog|lastbuildstate|suo|sdf|exp|o|a)$/i;
    const ignoredBuiltBins = /\.(exe|apk|aab)$/i;
    let added = 0;
    for (const f of files) {
      const rel = f.webkitRelativePath || f.name;
      if (ignoredDirs.test(rel) || ignoredExts.test(f.name)) continue;
      if (isMulti && ignoredBuiltBins.test(f.name)) continue;
      fd.append("rel_path", rel);
      fd.append("files", f, f.name);
      added++;
    }
    if (!added) {
      showToast("No valid project files selected.", "error");
      return;
    }
    showToast(`Importing ${added} source files...`);
    try {
      const res = await fetch("/api/projects/upload", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Upload failed");
      applyLoadedProject(data);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function uploadZip(file) {
    showToast("Importing project archive...");
    const fd = new FormData();
    if (state.projectId) fd.append("prev_project_id", state.projectId);
    fd.append("zip_file", file, file.name);
    try {
      const res = await fetch("/api/projects/upload", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "ZIP upload failed");
      applyLoadedProject(data);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function loadSample(kind) {
    showToast(`Loading sample ${kind.toUpperCase()} project...`);
    try {
      const res = await fetch("/api/projects/load-sample", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Failed to load sample");
      applyLoadedProject(data);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function applyLoadedProject(data) {
    state.projectId = data.project_id;
    state.analysis = data.analysis;
    const a = data.analysis;
    const d = a.discovery;

    $("projectInfoWrap").classList.remove("hidden");
    $("projNameText").textContent = a.project_name;
    $("projKindPill").textContent = a.project_kind;
    $("projCompatPill").textContent = a.status_badge;
    $("sdkLineText").textContent = "SDKs: " + data.sdk_line;

    $("metricLang").textContent = a.language;
    $("metricFramework").textContent = a.framework;
    $("metricFiles").textContent = String(a.file_count);
    $("metricBuilder").textContent = a.builder;

    $("discOldApp").textContent = d.old_app_name || "-";
    $("discOldProduct").textContent = d.old_product || "-";
    $("discOldCompany").textContent = d.old_company || "None detected";
    $("discIconsLogos").textContent = `${d.icons_count} icon(s), ${d.logos_count} logo(s)`;
    $("discHits").textContent = `${d.login_hits} login, ${d.splash_hits} splash`;
    $("discKeyAuth").textContent = d.keyauth_label || "Not detected";
    $("discTargets").textContent = (d.updatable_targets && d.updatable_targets.length)
      ? d.updatable_targets.join(", ")
      : "Auto-generated targets";

    // Switch labels between EXE, DLL, and APK
    if (a.is_apk) {
      $("brandingHeading").textContent = "APK Application Branding";
      $("lblFilename").textContent = "APK Filename (without .apk)";
      $("lblIconAsset").textContent = "APK Icon";
      $("previewSubtitle").textContent = "Android APK Preview";
      $("apkPackageRow").classList.remove("hidden");
      $("downloadArtifactBtn").textContent = "DOWNLOAD APK";
      $("selArch").innerHTML = `
        <option value="arm64-v8a" selected>arm64-v8a (Android 64-bit)</option>
        <option value="universal">universal (All ABIs)</option>
      `;
      if (d.old_package) $("inpPackageName").value = d.old_package;
    } else if (a.is_library_dll || a.output_ext === ".dll") {
      $("brandingHeading").textContent = "DLL Application Branding";
      $("lblFilename").textContent = "DLL Filename (without .dll)";
      $("lblIconAsset").textContent = "DLL / App Icon";
      $("previewSubtitle").textContent = "Windows DLL Preview (NativeAOT)";
      $("apkPackageRow").classList.add("hidden");
      $("downloadArtifactBtn").textContent = "DOWNLOAD DLL";
      $("selArch").innerHTML = `
        <option value="x64" selected>x64 (Windows 64-bit)</option>
        <option value="x86">x86 (Windows 32-bit)</option>
      `;
      $("chkSelfContained").checked = true;
    } else {
      $("brandingHeading").textContent = "EXE Application Branding";
      $("lblFilename").textContent = "EXE Filename (without .exe)";
      $("lblIconAsset").textContent = "EXE Icon";
      $("previewSubtitle").textContent = "Windows EXE Preview";
      $("apkPackageRow").classList.add("hidden");
      $("downloadArtifactBtn").textContent = "DOWNLOAD EXE";
      $("selArch").innerHTML = `
        <option value="x64" selected>x64 (Windows 64-bit)</option>
        <option value="x86">x86 (Windows 32-bit)</option>
      `;
    }

    // Populate sensible defaults (preserving Client.dll for C# library projects)
    const cleanBase = a.project_name.replace(/[^A-Za-z0-9_-]/g, "_");
    $("inpExeFilename").value = (a.is_library_dll && a.default_output_name) ? a.default_output_name : (cleanBase || "ZYREX_APP");
    $("inpAppName").value = (d.old_app_name && d.old_app_name !== "Client") ? d.old_app_name : a.project_name;
    $("inpProductName").value = $("inpAppName").value;
    $("inpDescription").value = `${a.project_name} - Built with ZYREX SRC BUILDER`;
    if (d.old_version && d.old_version !== "1.0.0.0") $("inpVersion").value = d.old_version;

    // Pre-fill KeyAuth hints if discovered
    if (d.keyauth_hints) {
      if (d.keyauth_hints.name && !$("inpKaAppName").value) $("inpKaAppName").value = d.keyauth_hints.name;
      if (d.keyauth_hints.ownerid && !$("inpKaOwnerId").value) $("inpKaOwnerId").value = d.keyauth_hints.ownerid;
      if (d.keyauth_hints.version) $("inpKaVersion").value = d.keyauth_hints.version;
    }

    updatePreview();
    showToast(`Imported ${a.project_name} (${a.language})`, "success");
  }

  $("removeProjectBtn").addEventListener("click", async () => {
    if (state.projectId) {
      await fetch(`/api/projects/${state.projectId}`, { method: "DELETE" });
    }
    state.projectId = null;
    state.analysis = null;
    $("projectInfoWrap").classList.add("hidden");
    $("buildProgressWrap").classList.add("hidden");
    $("buildVerifiedBar").classList.add("hidden");
    $("verificationReportCard").classList.add("hidden");
    showToast("Project removed.");
  });

  // Asset Uploaders (Icon, Logo, Login, Splash)
  document.querySelectorAll(".btn-upload-asset").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.getAttribute("data-asset");
      $(`file_${key}`).click();
    });
  });

  [
    ["exe_icon", "thumbExeIcon"],
    ["app_logo", "thumbAppLogo"],
    ["login_logo", "thumbLoginLogo"],
    ["splash_logo", "thumbSplashLogo"],
  ].forEach(([key, thumbId]) => {
    $(`file_${key}`).addEventListener("change", (e) => {
      const file = e.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        state.images[key] = reader.result;
        $(thumbId).innerHTML = `<img src="${reader.result}" alt="${key}" />`;
        updatePreview();
        showToast(`Loaded ${key.replace("_", " ")} (${file.name})`, "success");
      };
      reader.readAsDataURL(file);
    });
  });

  // KeyAuth UI State
  function refreshKeyAuthUI() {
    const enabled = $("chkKaEnabled").checked;
    const appName = $("inpKaAppName").value.trim();
    const ownerId = $("inpKaOwnerId").value.trim();
    const secret = $("inpKaSecret").value.trim();
    const pill = $("kaStatusPill");
    const banner = $("kaBanner");

    $("kaFieldsWrap").classList.toggle("disabled-look", !enabled);

    if (!enabled) {
      pill.textContent = "unconfigured";
      pill.className = "pill-unconfigured";
      banner.classList.add("hidden");
    } else if (appName && ownerId) {
      pill.textContent = "configured";
      pill.className = "pill-configured";
      if (!state.kaValidated) {
        banner.className = "ka-banner amber";
        banner.textContent = secret
          ? "Credentials entered — ready to inject on build (click Validate & Test Connection to verify with KeyAuth API)."
          : "Credentials entered (v1.3 / secret-optional mode) — ready to inject on build.";
        banner.classList.remove("hidden");
      }
    } else {
      pill.textContent = "incomplete";
      pill.className = "pill-unconfigured";
      banner.className = "ka-banner amber";
      banner.textContent = "Enter Application Name, Owner ID, and App Secret to enable KeyAuth injection.";
      banner.classList.remove("hidden");
    }
    updatePreview();
  }

  $("chkKaEnabled").addEventListener("change", refreshKeyAuthUI);
  ["inpKaAppName", "inpKaAppId", "inpKaOwnerId", "inpKaVersion", "inpKaSecret", "inpKaEndpoint"].forEach((id) => {
    $(id).addEventListener("input", () => {
      if (["inpKaAppName", "inpKaOwnerId", "inpKaSecret"].includes(id) && $(id).value.trim()) {
        $("chkKaEnabled").checked = true;
      }
      state.kaValidated = false;
      refreshKeyAuthUI();
    });
  });

  $("toggleSecretBtn").addEventListener("click", () => {
    const inp = $("inpKaSecret");
    inp.type = inp.type === "password" ? "text" : "password";
  });

  $("validateKaBtn").addEventListener("click", async () => {
    const banner = $("kaBanner");
    banner.className = "ka-banner amber";
    banner.textContent = "Testing connection to KeyAuth v1.2 API...";
    banner.classList.remove("hidden");

    try {
      const res = await fetch("/api/keyauth/validate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          app_name: $("inpKaAppName").value.trim(),
          owner_id: $("inpKaOwnerId").value.trim(),
          app_secret: $("inpKaSecret").value.trim(),
          app_version: $("inpKaVersion").value.trim() || "1.0",
          endpoint: $("inpKaEndpoint").value.trim() || "https://keyauth.win/api/1.2/",
        }),
      });
      const data = await res.json();
      if (data.valid) {
        state.kaValidated = true;
        $("chkKaEnabled").checked = true;
        refreshKeyAuthUI();
        banner.className = "ka-banner green";
        banner.textContent = data.message;
        showToast("KeyAuth connection verified!", "success");
      } else {
        state.kaValidated = false;
        banner.className = "ka-banner red";
        banner.textContent = data.message || "KeyAuth validation failed.";
      }
    } catch (err) {
      banner.className = "ka-banner red";
      banner.textContent = `Validation request failed: ${err.message}`;
    }
  });

  // Live Preview Tabs & Sync
  $("tabLogin").addEventListener("click", () => {
    $("tabLogin").classList.add("active");
    $("tabSplash").classList.remove("active");
    $("previewStageLogin").classList.remove("hidden");
    $("previewStageSplash").classList.add("hidden");
  });

  $("tabSplash").addEventListener("click", () => {
    $("tabSplash").classList.add("active");
    $("tabLogin").classList.remove("active");
    $("previewStageSplash").classList.remove("hidden");
    $("previewStageLogin").classList.add("hidden");
  });

  function updatePreview() {
    const appName = $("inpAppName").value.trim() || "ZYREX APP";
    const devName = $("inpDeveloperName").value.trim() || "REXA";
    const compName = $("inpCompanyName").value.trim() || "REXA Studio";
    const ver = $("inpVersion").value.trim() || "1.0.0.0";
    const rawFile = $("inpExeFilename").value.trim() || "ZYREX_APP";
    const ext = state.analysis?.output_ext || (state.analysis?.is_apk ? ".apk" : ".exe");

    $("previewWinTitle").textContent = appName;
    $("previewAppName").textContent = appName;
    $("previewDevName").textContent = devName;
    $("previewOutputFile").textContent = rawFile + ext;
    $("previewCompany").textContent = compName;
    $("previewVersion").textContent = ver;

    $("stageLoginBrand").textContent = appName;
    $("stageSplashTitle").textContent = appName;
    $("stageSplashVer").textContent = ver;

    const kaEnabled = $("chkKaEnabled").checked;
    const kaName = $("inpKaAppName").value.trim();
    const kaSummary = kaEnabled ? `Enabled (${kaName || "Configured"})` : "Disabled";
    $("previewKeyAuth").textContent = kaSummary;
    if ($("sbKaBadge")) $("sbKaBadge").textContent = `KeyAuth: ${kaSummary}`;
    if ($("sbProjectName")) $("sbProjectName").textContent = state.analysis ? state.analysis.project_name : "No project loaded";

    // Preview Images
    const iconSrc = state.images.exe_icon || state.images.app_logo;
    if (iconSrc) {
      $("previewMiniIcon").innerHTML = `<img src="${iconSrc}" alt="icon" />`;
      $("previewBigIcon").innerHTML = `<img src="${iconSrc}" alt="icon" />`;
    } else {
      const letter = appName[0]?.toUpperCase() || "Z";
      $("previewMiniIcon").textContent = letter;
      $("previewBigIcon").textContent = letter;
    }

    const loginSrc = state.images.login_logo || state.images.app_logo;
    if (loginSrc) {
      $("stageLoginBanner").style.backgroundImage = `linear-gradient(rgba(0,0,0,0.45), rgba(0,0,0,0.45)), url('${loginSrc}')`;
    } else {
      $("stageLoginBanner").style.backgroundImage = "";
    }

    const splashSrc = state.images.splash_logo || state.images.app_logo || state.images.exe_icon;
    if (splashSrc) {
      $("stageSplashLogo").innerHTML = `<img src="${splashSrc}" alt="splash" />`;
    } else {
      $("stageSplashLogo").textContent = appName[0]?.toUpperCase() || "Z";
    }
  }

  ["inpExeFilename", "inpAppName", "inpProductName", "inpCompanyName", "inpDeveloperName", "inpVersion", "inpDescription"].forEach((id) => {
    $(id).addEventListener("input", updatePreview);
  });

  // Build Execution
  $("buildBtn").addEventListener("click", async () => {
    if (!state.projectId) {
      showToast("Please upload or load a project first (+ ADD PROJECT).", "error");
      return;
    }

    state.buildId = null;
    state.missingReq = null;
    $("installReqBtn").classList.add("hidden");
    const buildBtn = $("buildBtn");
    buildBtn.disabled = true;
    $("buildProgressWrap").classList.remove("hidden");
    $("buildVerifiedBar").classList.add("hidden");
    $("verificationReportCard").classList.add("hidden");
    $("buildTerminal").textContent = "";
    $("buildProgressBar").style.width = "5%";
    $("buildStagePill").className = "pill-starting";
    $("buildStagePill").textContent = "starting";

    const payload = {
      project_id: state.projectId,
      branding: {
        exe_filename: ($("inpExeFilename").value.trim() || "ZYREX_APP").replace(/\.(exe|apk|dll)$/i, ""),
        app_name: $("inpAppName").value.trim() || "ZYREX APP",
        product_name: $("inpProductName").value.trim() || "ZYREX APP",
        company_name: $("inpCompanyName").value.trim() || "REXA Studio",
        developer_name: $("inpDeveloperName").value.trim() || "REXA",
        version: $("inpVersion").value.trim() || "1.0.0.0",
        file_description: $("inpDescription").value.trim() || "Built with ZYREX SRC BUILDER",
        package_name: $("inpPackageName").value.trim() || "com.zyrex.app",
      },
      keyauth: {
        enabled: $("chkKaEnabled").checked,
        app_name: $("inpKaAppName").value.trim(),
        app_id: $("inpKaAppId").value.trim(),
        owner_id: $("inpKaOwnerId").value.trim(),
        app_version: $("inpKaVersion").value.trim() || "1.0",
        app_secret: $("inpKaSecret").value.trim(),
        endpoint: $("inpKaEndpoint").value.trim() || "https://keyauth.win/api/1.2/",
        hwid_lock: $("chkHwidLock").checked,
      },
      images: state.images,
      build_opts: {
        config: $("selConfig").value,
        arch: $("selArch").value,
        self_contained: $("chkSelfContained").checked,
      },
    };

    try {
      const res = await fetch("/api/builds/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Failed to start build");
      state.buildId = data.build_id;
      pollBuildStatus();
    } catch (err) {
      buildBtn.disabled = false;
      showToast(err.message, "error");
    }
  });

  function pollBuildStatus() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(async () => {
      if (!state.buildId) return;
      try {
        const res = await fetch(`/api/builds/${state.buildId}`);
        const b = await res.json();
        $("buildProgressBar").style.width = `${b.progress || 10}%`;
        $("buildStatusText").textContent = `Build ${b.build_id} — ${b.stage_text || b.status}`;
        $("buildStagePill").textContent = b.status;
        $("buildStagePill").className = `pill-${b.status}`;

        const term = $("buildTerminal");
        term.textContent = (b.logs || []).join("\n");
        term.scrollTop = term.scrollHeight;

        if (b.status === "succeeded") {
          clearInterval(state.pollTimer);
          $("buildBtn").disabled = false;
          $("buildStatusText").textContent = `Build ${b.build_id} verified and completed (${state.analysis?.builder || "builder"})`;
          showBuildSuccess(b);
          showToast("REBRAND & BUILD succeeded!", "success");
        } else if (b.status === "failed") {
          clearInterval(state.pollTimer);
          $("buildBtn").disabled = false;
          if (b.missing_requirement && b.missing_requirement.id) {
            state.missingReq = b.missing_requirement;
            const instBtn = $("installReqBtn");
            instBtn.textContent = `⬇ ${b.missing_requirement.btn_text || ("Install " + b.missing_requirement.label)}`;
            instBtn.disabled = false;
            instBtn.classList.remove("hidden");
          } else {
            state.missingReq = null;
            $("installReqBtn").classList.add("hidden");
          }
          showToast(`Build failed: ${b.error || "See terminal log"}`, "error");
        }
      } catch (err) {
        // transient poll error ignored
      }
    }, 350);
  }

  // 1-Click Missing Requirement Installer & Auto-Rebuild
  $("installReqBtn").addEventListener("click", async () => {
    if (!state.missingReq || !state.missingReq.id) return;
    const req = state.missingReq;
    const instBtn = $("installReqBtn");
    instBtn.disabled = true;
    instBtn.textContent = `Installing ${req.label}...`;
    $("buildBtn").disabled = true;
    $("buildStagePill").className = "pill-building";
    $("buildStagePill").textContent = "installing";
    $("buildProgressBar").style.width = "5%";
    showToast(`Downloading & installing ${req.label}...`);

    try {
      const res = await fetch("/api/requirements/install", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ req_id: req.id }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Failed to start installer");

      const iid = data.install_id;
      const timer = setInterval(async () => {
        try {
          const r2 = await fetch(`/api/requirements/${iid}`);
          const job = await r2.json();
          $("buildProgressBar").style.width = `${job.progress || 10}%`;
          $("buildStatusText").textContent = job.stage_text || `Installing ${req.label}...`;
          const term = $("buildTerminal");
          term.textContent = (job.logs || []).join("\n");
          term.scrollTop = term.scrollHeight;

          if (job.status === "succeeded") {
            clearInterval(timer);
            instBtn.classList.add("hidden");
            state.missingReq = null;
            if (job.sdk_line) $("sdkLineText").textContent = "SDKs: " + job.sdk_line;
            if ($("projCompatPill")) $("projCompatPill").textContent = "Compatible & Ready";
            showToast(`${req.label} installed! Starting rebuild...`, "success");
            $("buildBtn").disabled = false;
            $("buildBtn").click();
          } else if (job.status === "failed") {
            clearInterval(timer);
            instBtn.disabled = false;
            instBtn.textContent = `⬇ Retry Install ${req.label}`;
            $("buildStagePill").className = "pill-failed";
            $("buildStagePill").textContent = "failed";
            $("buildBtn").disabled = false;
            showToast(`Install failed: ${job.error || "See terminal"}`, "error");
          }
        } catch (e) {}
      }, 450);
    } catch (err) {
      instBtn.disabled = false;
      instBtn.textContent = `⬇ ${req.btn_text || ("Install " + req.label)}`;
      $("buildBtn").disabled = false;
      showToast(err.message, "error");
    }
  });

  function showBuildSuccess(b) {
    const r = b.result;
    const v = r.verification;
    $("verifiedFilename").textContent = v.filename;
    $("verifiedSize").textContent = `${v.size_mb} MB (${v.size_bytes} bytes)`;
    $("downloadArtifactBtn").href = `/api/builds/${b.build_id}/download`;
    $("downloadArtifactBtn").textContent = state.analysis?.is_apk
      ? "DOWNLOAD APK"
      : (state.analysis?.is_library_dll || state.analysis?.output_ext === ".dll")
        ? "DOWNLOAD DLL"
        : "DOWNLOAD EXE";
    $("buildVerifiedBar").classList.remove("hidden");

    const vi = v.version_info || {};
    const cells = [
      ["Output File", v.filename],
      ["Architecture", v.arch || "x64"],
      ["Embedded Icons", String(v.icons ?? 0)],
      ["ProductName", vi.ProductName || $("inpProductName").value],
      ["CompanyName", vi.CompanyName || $("inpCompanyName").value],
      ["FileVersion", vi.FileVersion || $("inpVersion").value],
      ["FileDescription", vi.FileDescription || $("inpDescription").value],
      ["LegalCopyright", vi.LegalCopyright || $("inpDeveloperName").value],
      ["KeyAuth Status", $("chkKaEnabled").checked ? `Injected (${$("inpKaAppName").value || "Configured"})` : "Disabled"],
    ];

    $("verificationGrid").innerHTML = cells
      .map(([k, val]) => `<div class="report-cell">${k}<strong>${escapeHtml(String(val))}</strong></div>`)
      .join("");
    $("verificationReportCard").classList.remove("hidden");
  }

  function escapeHtml(s) {
    return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  // Ensure background video auto-plays cleanly locally & on any public host
  const bgVideo = $("bgVideo");
  if (bgVideo) {
    const tryPlay = () => {
      bgVideo.muted = true;
      bgVideo.playsInline = true;
      const p = bgVideo.play();
      if (p && typeof p.catch === "function") p.catch(() => {});
    };
    bgVideo.addEventListener("loadedmetadata", tryPlay);
    bgVideo.addEventListener("canplay", tryPlay);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) tryPlay(); });
    document.addEventListener("pointerdown", tryPlay, { once: true });
    tryPlay();
  }

  // Auto-wipe ephemeral server files when closing/refreshing tab
  window.addEventListener("pagehide", () => {
    if (state.projectId && navigator.sendBeacon) {
      navigator.sendBeacon(
        "/api/projects/cleanup",
        new Blob([JSON.stringify({ project_id: state.projectId })], { type: "application/json" })
      );
    }
  });

  // Initial health check
  fetch("/api/health")
    .then((r) => r.json())
    .then((d) => {
      if (d.sdk_line) $("sdkLineText").textContent = "SDKs: " + d.sdk_line;
    })
    .catch(() => {});

  // =========================================================
  // LIQUID GLASS MOUSE-TRACKING ENGINE & FLUID CANVAS
  // =========================================================
  function initLiquidEngine() {
    const canvas = $("liquidBgCanvas");
    const cursorGlow = $("cursorGlow");
    const cards = Array.from(document.querySelectorAll(".glass-card"));
    if (!canvas) return;
    const ctx = canvas.getContext("2d");

    let w = (canvas.width = window.innerWidth);
    let h = (canvas.height = window.innerHeight);

    const mouse = { x: w * 0.5, y: h * 0.35, lx: w * 0.5, ly: h * 0.35, vx: 0, vy: 0, active: false };
    const droplets = [];
    const ripples = [];

    const blobs = [
      { bx: 0.18, by: 0.22, r: 240, hue: 192, sx: 0.38, sy: 0.31, phase: 0.0, px: 0, py: 0 },
      { bx: 0.80, by: 0.24, r: 270, hue: 258, sx: 0.31, sy: 0.42, phase: 1.4, px: 0, py: 0 },
      { bx: 0.50, by: 0.58, r: 290, hue: 204, sx: 0.27, sy: 0.35, phase: 2.7, px: 0, py: 0 },
      { bx: 0.24, by: 0.82, r: 230, hue: 175, sx: 0.41, sy: 0.29, phase: 3.9, px: 0, py: 0 },
      { bx: 0.78, by: 0.76, r: 255, hue: 275, sx: 0.34, sy: 0.38, phase: 5.1, px: 0, py: 0 },
    ];

    window.addEventListener("resize", () => {
      w = canvas.width = window.innerWidth;
      h = canvas.height = window.innerHeight;
    });

    let lastSpawnX = mouse.x;
    let lastSpawnY = mouse.y;

    window.addEventListener("pointermove", (e) => {
      mouse.vx = e.clientX - mouse.x;
      mouse.vy = e.clientY - mouse.y;
      mouse.x = e.clientX;
      mouse.y = e.clientY;
      mouse.active = true;

      const dist = Math.hypot(mouse.x - lastSpawnX, mouse.y - lastSpawnY);
      if (dist > 14) {
        lastSpawnX = mouse.x;
        lastSpawnY = mouse.y;
        const speed = Math.min(18, Math.hypot(mouse.vx, mouse.vy));
        droplets.push({
          x: mouse.x + (Math.random() - 0.5) * 10,
          y: mouse.y + (Math.random() - 0.5) * 10,
          vx: mouse.vx * 0.14 + (Math.random() - 0.5) * 0.9,
          vy: mouse.vy * 0.14 + (Math.random() - 0.5) * 0.9,
          r: 12 + speed * 1.15 + Math.random() * 14,
          alpha: 0.42,
          hue: 188 + Math.random() * 75,
        });
        if (droplets.length > 36) droplets.shift();

        if (dist > 28) {
          ripples.push({
            x: mouse.x,
            y: mouse.y,
            r: 8,
            maxR: 68 + speed * 3.2,
            alpha: 0.34,
            hue: 192 + Math.random() * 50,
          });
          if (ripples.length > 14) ripples.shift();
        }
      }
    }, { passive: true });

    window.addEventListener("pointerdown", (e) => {
      ripples.push({
        x: e.clientX,
        y: e.clientY,
        r: 10,
        maxR: 155,
        alpha: 0.55,
        hue: 190,
      });
      for (let i = 0; i < 6; i++) {
        const ang = (Math.PI * 2 * i) / 6 + Math.random() * 0.5;
        droplets.push({
          x: e.clientX,
          y: e.clientY,
          vx: Math.cos(ang) * (1.8 + Math.random() * 1.4),
          vy: Math.sin(ang) * (1.8 + Math.random() * 1.4),
          r: 16 + Math.random() * 14,
          alpha: 0.48,
          hue: 190 + Math.random() * 70,
        });
      }
    }, { passive: true });

    function updateCardsSpecular(cx, cy) {
      for (let i = 0; i < cards.length; i++) {
        const card = cards[i];
        const rect = card.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) continue;
        const mx = cx - rect.left;
        const my = cy - rect.top;
        card.style.setProperty("--mx", `${mx.toFixed(1)}px`);
        card.style.setProperty("--my", `${my.toFixed(1)}px`);

        // Proximity glow falls off smoothly outside the card bounds
        const dx = Math.max(rect.left - cx, 0, cx - rect.right);
        const dy = Math.max(rect.top - cy, 0, cy - rect.bottom);
        const d = Math.hypot(dx, dy);
        const glow = d < 280 ? 0.38 + (1 - d / 280) * 0.62 : 0.36;
        card.style.setProperty("--glass-glow", glow.toFixed(2));
      }
    }

    let startTs = performance.now();
    function frame(now) {
      const t = (now - startTs) * 0.001;

      // Smooth cursor inertia
      mouse.lx += (mouse.x - mouse.lx) * 0.16;
      mouse.ly += (mouse.y - mouse.ly) * 0.16;

      if (cursorGlow) {
        cursorGlow.style.transform = `translate3d(${mouse.lx}px, ${mouse.ly}px, 0) translate(-50%, -50%)`;
      }
      updateCardsSpecular(mouse.lx, mouse.ly);

      ctx.clearRect(0, 0, w, h);
      ctx.globalCompositeOperation = "lighter";

      // Ambient + mouse-reactive liquid blobs
      for (let i = 0; i < blobs.length; i++) {
        const b = blobs[i];
        const targetX = b.bx * w + Math.sin(t * b.sx + b.phase) * 75;
        const targetY = b.by * h + Math.cos(t * b.sy + b.phase) * 58;

        // Magnetic liquid pull toward cursor when nearby
        const dx = mouse.lx - targetX;
        const dy = mouse.ly - targetY;
        const dist = Math.hypot(dx, dy) || 1;
        const pull = dist < 420 ? (1 - dist / 420) * 62 : 0;
        b.px += ((targetX + (dx / dist) * pull) - b.px) * 0.05;
        b.py += ((targetY + (dy / dist) * pull) - b.py) * 0.05;

        const pulseR = b.r + Math.sin(t * 1.1 + b.phase) * 22;
        const grad = ctx.createRadialGradient(b.px, b.py, pulseR * 0.06, b.px, b.py, pulseR);
        grad.addColorStop(0, `hsla(${b.hue}, 96%, 72%, 0.42)`);
        grad.addColorStop(0.45, `hsla(${(b.hue + 24) % 360}, 90%, 58%, 0.22)`);
        grad.addColorStop(1, "hsla(210, 90%, 50%, 0)");

        ctx.fillStyle = grad;
        ctx.beginPath();
        ctx.arc(b.px, b.py, pulseR, 0, Math.PI * 2);
        ctx.fill();
      }

      // Flowing translucent liquid waves distorted smoothly by mouse cursor
      const waves = [
        { baseY: 0.28, amp: 44, freq: 0.0042, speed: 1.15, hue: 192, alpha: 0.17 },
        { baseY: 0.56, amp: 52, freq: 0.0034, speed: -0.85, hue: 252, alpha: 0.14 },
        { baseY: 0.80, amp: 38, freq: 0.0048, speed: 0.95, hue: 178, alpha: 0.16 },
      ];
      for (let k = 0; k < waves.length; k++) {
        const wv = waves[k];
        const cy = wv.baseY * h;
        ctx.beginPath();
        ctx.moveTo(0, h);
        for (let x = 0; x <= w; x += 28) {
          const dx = x - mouse.lx;
          const dy = cy - mouse.ly;
          const d = Math.hypot(dx, dy);
          const mouseLift = d < 320 ? Math.cos((d / 320) * (Math.PI * 0.5)) * (mouse.ly < cy ? -46 : 46) : 0;
          const y =
            cy +
            Math.sin(x * wv.freq + t * wv.speed) * wv.amp +
            Math.cos(x * wv.freq * 0.55 - t * 0.7) * (wv.amp * 0.45) +
            mouseLift;
          ctx.lineTo(x, y);
        }
        ctx.lineTo(w, h);
        ctx.closePath();

        const wg = ctx.createLinearGradient(0, cy - 90, 0, h);
        wg.addColorStop(0, `hsla(${wv.hue}, 95%, 72%, ${wv.alpha})`);
        wg.addColorStop(0.35, `hsla(${(wv.hue + 28) % 360}, 88%, 56%, ${wv.alpha * 0.45})`);
        wg.addColorStop(1, "hsla(215, 90%, 45%, 0)");
        ctx.fillStyle = wg;
        ctx.fill();
      }

      // Live viscous liquid droplet trail under mouse
      for (let i = droplets.length - 1; i >= 0; i--) {
        const d = droplets[i];
        d.x += d.vx;
        d.y += d.vy;
        d.vx *= 0.94;
        d.vy *= 0.94;
        d.r *= 0.975;
        d.alpha -= 0.011;
        if (d.alpha <= 0.01 || d.r < 2) {
          droplets.splice(i, 1);
          continue;
        }
        const dg = ctx.createRadialGradient(d.x, d.y, 1, d.x, d.y, d.r);
        dg.addColorStop(0, `hsla(${d.hue}, 98%, 80%, ${Math.min(1, d.alpha * 1.15)})`);
        dg.addColorStop(0.5, `hsla(${d.hue + 24}, 92%, 64%, ${d.alpha * 0.55})`);
        dg.addColorStop(1, `hsla(${d.hue}, 90%, 50%, 0)`);
        ctx.fillStyle = dg;
        ctx.beginPath();
        ctx.arc(d.x, d.y, d.r, 0, Math.PI * 2);
        ctx.fill();
      }

      // Expanding liquid ripple rings
      for (let i = ripples.length - 1; i >= 0; i--) {
        const rp = ripples[i];
        rp.r += (rp.maxR - rp.r) * 0.1 + 1.4;
        rp.alpha *= 0.935;
        if (rp.alpha <= 0.015 || rp.r >= rp.maxR) {
          ripples.splice(i, 1);
          continue;
        }
        ctx.strokeStyle = `hsla(${rp.hue}, 95%, 78%, ${rp.alpha})`;
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.arc(rp.x, rp.y, rp.r, 0, Math.PI * 2);
        ctx.stroke();
      }

      ctx.globalCompositeOperation = "source-over";
      requestAnimationFrame(frame);
    }

    requestAnimationFrame(frame);
  }

  initLiquidEngine();
  updatePreview();
})();
