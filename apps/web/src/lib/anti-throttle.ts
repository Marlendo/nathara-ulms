import { useEffect, useState } from 'react'

/**
 * SIMRS (f) — daftar tidak boleh membanjiri backend (429).
 *
 * Empat lapis: query key stabil (di `jobKeys`/`customerKeys`, input yang sudah
 * di-debounce), `enabled` guard saat org masih berganti / input belum settle,
 * retry TERBATAS dengan backoff (429 TIDAK di-retry), dan pesan jujur + tombol
 * "Coba lagi" di halaman. Copy 429 dibedakan dari error biasa.
 */
export const RATE_LIMIT_MESSAGE =
  'Terlalu banyak permintaan. Tunggu sebentar lalu coba lagi.'

/** Error HTTP 429 dari `CalibraApiError` (atau bentuk mentahnya). */
export function isRateLimitedError(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    Reflect.get(error, 'status') === 429
  )
}

/** 429 tidak diulang otomatis; error lain maksimal dua kali. */
export function listQueryRetry(failureCount: number, error: unknown): boolean {
  return !isRateLimitedError(error) && failureCount < 2
}

/** Backoff eksponensial ringan, plafon 4 detik. */
export function listRetryDelay(attempt: number): number {
  return Math.min(1000 * 2 ** attempt, 4000)
}

/** Debounce waktu nyata untuk input pencarian daftar (bukan `useDeferredValue`). */
export function useDebouncedSearch(value: string, delayMs = 400) {
  const [settled, setSettled] = useState(value)
  const [pending, setPending] = useState(false)

  useEffect(() => {
    if (value === settled) {
      setPending(false)
      return
    }
    setPending(true)
    const timer = setTimeout(() => {
      setSettled(value)
      setPending(false)
    }, delayMs)
    return () => clearTimeout(timer)
  }, [value, settled, delayMs])

  return { value: settled, pending }
}
