export const WINDOWS_PACKAGE_PATH = '/api/installer/windows/package';
export const WINDOWS_PACKAGE_NAME = 'milvago-windows-package.zip';

export const packageDownloads = {
  'windows-package': { path: WINDOWS_PACKAGE_PATH, name: WINDOWS_PACKAGE_NAME },
  'macos-package': { path: '/api/installer/macos/package', name: 'milvago-macos-package.zip' },
} as const;
export type PackageDownload = keyof typeof packageDownloads;

export function packageBlob(response: Response, kind: PackageDownload): Promise<Blob> {
  if (kind === 'macos-package' && response.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !== 'application/zip') {
    throw new Error('Unexpected macOS installer response');
  }
  return response.blob();
}

export function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  document.body.append(link);
  try { link.click(); } finally { link.remove(); window.setTimeout(() => URL.revokeObjectURL(url), 0); }
}
