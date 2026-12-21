chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "scan-qr-shield",
    title: "Scan QR Image with QR Shield",
    contexts: ["image"]
  });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== "scan-qr-shield" || !info.srcUrl) return;

  try {
    const imgResp = await fetch(info.srcUrl);
    const blob = await imgResp.blob();
    const formData = new FormData();
    formData.append("qr_image", blob, "web_qr.png");

    const apiResp = await fetch("http://127.0.0.1:5000/scan", {
      method: "POST",
      body: formData
    });
    const result = await apiResp.json();
    await chrome.storage.local.set({ lastQrResult: result });
    chrome.action.openPopup();
  } catch (err) {
    await chrome.storage.local.set({
      lastQrResult: { success: false, error: "Ensure Flask server is running on http://127.0.0.1:5000" }
    });
    chrome.action.openPopup();
  }
});