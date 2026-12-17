if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
}

async function loadSupportPix(amountCents) {
  const msg = document.getElementById("amountMsg");
  msg.className = "muted";
  msg.textContent = "Gerando QR Code e Copia e Cola localmente...";

  const query = amountCents ? `?amountCents=${encodeURIComponent(String(amountCents))}` : "";
  const res = await fetch(`/api/public/support-pix${query}`, { cache: "no-store" });
  const data = await res.json();

  if (!res.ok) {
    msg.className = "status-err";
    msg.textContent = data.error || "Não foi possível gerar o Pix para esse valor.";
    return;
  }

  if (!data.enabled) {
    document.getElementById("disabledCard").classList.remove("hidden");
    document.getElementById("pixSupportCard").classList.add("hidden");
    return;
  }

  document.getElementById("disabledCard").classList.add("hidden");
  document.getElementById("pixSupportCard").classList.remove("hidden");

  document.getElementById("recipientMeta").textContent =
    `Recebedor: ${data.recipientName} (${data.city}) · ${data.description}`;
  document.getElementById("pixKeyText").textContent = data.pixKey;
  document.getElementById("pixBrCodeText").value = data.pixBrCode;
  document.getElementById("qrImg").src = data.qrSvgDataUri;
  document.getElementById("qrCaption").textContent = data.amountBrl
    ? `Escaneie no app do seu banco · ${data.amountBrl}`
    : "Escaneie no app do seu banco · Valor livre";

  msg.className = "status-ok";
  msg.textContent = data.amountBrl
    ? `QR Code e Copia e Cola prontos para ${data.amountBrl} (contribuição voluntária).`
    : "QR Code e Copia e Cola prontos para valor livre — digite o valor que desejar no seu banco.";
}

document.querySelectorAll("#amountChips button.chip").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#amountChips button.chip").forEach((b) => b.classList.remove("selected"));
    btn.classList.add("selected");
    document.getElementById("customAmountInput").value = "";
    const raw = btn.getAttribute("data-cents");
    loadSupportPix(raw ? Number(raw) : undefined);
  });
});

function applyCustomAmount() {
  const input = document.getElementById("customAmountInput");
  const val = Number(String(input.value).replace(",", "."));
  const msg = document.getElementById("amountMsg");
  if (!Number.isFinite(val) || val < 1 || val > 100000) {
    msg.className = "status-err";
    msg.textContent = "Informe um valor entre R$ 1,00 e R$ 100.000,00 (ou selecione Valor livre).";
    return;
  }
  document.querySelectorAll("#amountChips button.chip").forEach((b) => b.classList.remove("selected"));
  loadSupportPix(Math.round(val * 100));
}

async function copyText(elementId, successText) {
  const el = document.getElementById(elementId);
  const text = el.tagName === "TEXTAREA" || el.tagName === "INPUT" ? el.value : el.textContent;
  const feedback = document.getElementById("copyFeedback");
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const tmp = document.createElement("textarea");
      tmp.value = text;
      document.body.appendChild(tmp);
      tmp.select();
      document.execCommand("copy");
      document.body.removeChild(tmp);
    }
    feedback.className = "status-ok";
    feedback.textContent = successText;
    if (window.openrideToast) window.openrideToast(successText, "success");
  } catch {
    feedback.className = "status-err";
    feedback.textContent = "Não foi possível copiar automaticamente — selecione e copie manualmente.";
  }
}

document.getElementById("applyCustomAmountBtn")?.addEventListener("click", applyCustomAmount);
document.getElementById("copyPixKeyBtn")?.addEventListener("click", () => {
  void copyText("pixKeyText", "Chave Pix copiada!");
});
document.getElementById("copyPixBrCodeBtn")?.addEventListener("click", () => {
  void copyText("pixBrCodeText", "Pix Copia e Cola copiado!");
});

loadSupportPix(undefined);
