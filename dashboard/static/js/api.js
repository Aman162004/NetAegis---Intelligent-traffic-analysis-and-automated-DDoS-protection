window.NetAegisAPI = (() => {
  let authorization = null;

  async function signedHeaders(body = "") {
    if (!authorization) {
      const secret = window.prompt("Enter the local NetAegis operator signing secret");
      if (!secret) throw new Error("Operator authorization is required.");
      authorization = await crypto.subtle.importKey(
        "raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
      );
    }
    const bytes = await crypto.subtle.sign("HMAC", authorization, new TextEncoder().encode(body));
    const signature = Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, "0")).join("");
    return { "X-NetAegis-Signature": signature };
  }

  async function request(path, options = {}, raw = false) {
    const response = await fetch(path, { cache: "no-store", ...options });
    if (!response.ok) {
      if (response.status === 401) authorization = null;
      const result = await response.json().catch(() => ({}));
      const detail = typeof result.detail === "string" ? result.detail : result.detail?.map(item => item.msg).join("; ");
      throw new Error(detail || `Request failed (${response.status})`);
    }
    return raw ? response.blob() : response.json();
  }

  return {
    request,
    async post(path, payload, signed = false) {
      const body = payload === undefined ? "" : JSON.stringify(payload);
      const nonce = Date.now().toString();
      const headers = signed ? {
        ...await signedHeaders(nonce + ":POST:" + path + ":" + body),
        "X-NetAegis-Timestamp": nonce,
      } : {};
      if (body) headers["Content-Type"] = "application/json";
      return request(path, { method: "POST", body, headers });
    },
    async downloadPcap(path) {
      const nonce = Date.now().toString();
      return request(path, {
        headers: { ...await signedHeaders(`${nonce}:GET:${path}`), "X-NetAegis-Timestamp": nonce },
      }, true);
    },
  };
})();
