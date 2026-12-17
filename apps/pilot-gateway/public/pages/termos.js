if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
}

async function hydrateLegalConfig() {
  try {
    const cfg = window.openrideGetPublicConfig
      ? await window.openrideGetPublicConfig()
      : await fetch("/api/public/config").then((r) => r.json());
    if (!cfg) return;

    if (cfg.supportPixEnabled) {
      const sup = document.getElementById("footerSupportLink");
      if (sup) sup.classList.remove("hidden");
    }

    if (cfg.termsVersion) {
      const badge = document.getElementById("termsVersionBadge");
      const code = document.getElementById("termsVersionCode");
      if (badge) badge.textContent = `Versão ${cfg.termsVersion}`;
      if (code) code.textContent = cfg.termsVersion;
    }

    if (cfg.legalOperatorName) {
      const h = document.getElementById("legalOperatorNameHero");
      const b = document.getElementById("legalOperatorName");
      const p = document.getElementById("legalOperatorNamePrivacy");
      if (h) h.textContent = cfg.legalOperatorName;
      if (b) b.textContent = cfg.legalOperatorName;
      if (p) p.textContent = cfg.legalOperatorName;
    }

    if (cfg.legalContactEmail) {
      const slot = document.getElementById("legalContactEmailSlot");
      if (slot) {
        const link = document.createElement("a");
        link.href = `mailto:${cfg.legalContactEmail}`;
        link.textContent = cfg.legalContactEmail;
        slot.replaceChildren(link);
      }
    }

    if (cfg.legalForum) {
      const forumEl = document.getElementById("legalForumText");
      if (forumEl) forumEl.textContent = cfg.legalForum;
    }
  } catch {
    // Keep safe default labels
  }
}

hydrateLegalConfig();

if (location.pathname === "/privacidade") {
  const scrollToPrivacy = () => {
    setTimeout(() => {
      const el = document.getElementById("privacidade");
      if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 120);
  };
  if (document.readyState === "loading") {
    window.addEventListener("DOMContentLoaded", scrollToPrivacy);
  } else {
    scrollToPrivacy();
  }
}
