export function generateCryptographicNonce(byteLength = 16): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function generateUniqueRequestId(prefix = 'req'): string {
  if (typeof crypto.randomUUID === 'function') {
    return `${prefix}_${crypto.randomUUID()}`;
  }
  return `${prefix}_${generateCryptographicNonce(16)}`;
}

export async function sha256Hex(payload: unknown): Promise<string> {
  const text = typeof payload === 'string' ? payload : JSON.stringify(payload ?? {});
  const data = new TextEncoder().encode(text);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function detectClientDeviceInfo(): { deviceInfo: string; browserInfo: string; osInfo: string } {
  const ua = navigator.userAgent;
  let browserInfo = 'Modern Browser';
  if (/Edg\//i.test(ua)) browserInfo = 'Microsoft Edge';
  else if (/Firefox\//i.test(ua)) browserInfo = 'Mozilla Firefox';
  else if (/Chrome\//i.test(ua)) browserInfo = 'Google Chrome';
  else if (/Safari\//i.test(ua)) browserInfo = 'Apple Safari';

  let osInfo = 'Unknown OS';
  if (/Windows/i.test(ua)) osInfo = 'Windows';
  else if (/Mac OS X/i.test(ua)) osInfo = 'macOS';
  else if (/Linux/i.test(ua)) osInfo = 'Linux';
  else if (/Android/i.test(ua)) osInfo = 'Android';
  else if (/iPhone|iPad/i.test(ua)) osInfo = 'iOS';

  const deviceInfo = /Mobile|Android|iPhone/i.test(ua) ? 'Mobile Device' : 'Desktop Workstation';
  return { deviceInfo, browserInfo, osInfo };
}

export function downloadCsvFile(filename: string, headers: string[], rows: Array<Array<unknown>>): void {
  const escapeCell = (val: unknown) => {
    const str = val === null || val === undefined ? '' : String(val);
    return `"${str.replace(/"/g, '""')}"`;
  };
  const csv = [headers.map(escapeCell).join(','), ...rows.map((r) => r.map(escapeCell).join(','))].join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function evaluatePasswordStrength(password: string): {
  score: number;
  label: 'Weak' | 'Fair' | 'Strong' | 'Enterprise Grade';
  checks: { length: boolean; upper: boolean; lower: boolean; number: boolean; symbol: boolean };
} {
  const checks = {
    length: password.length >= 10,
    upper: /[A-Z]/.test(password),
    lower: /[a-z]/.test(password),
    number: /[0-9]/.test(password),
    symbol: /[^A-Za-z0-9]/.test(password),
  };
  const score = Object.values(checks).filter(Boolean).length;
  const label = score <= 2 ? 'Weak' : score === 3 ? 'Fair' : score === 4 ? 'Strong' : 'Enterprise Grade';
  return { score, label, checks };
}
