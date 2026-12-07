// Minimal in-memory localStorage. The test runtime here has no usable global localStorage.
export function memoryStorage() {
  const items = new Map()
  return {
    getItem: (key) => (items.has(key) ? items.get(key) : null),
    setItem: (key, value) => { items.set(key, String(value)) },
    removeItem: (key) => { items.delete(key) },
    clear: () => { items.clear() },
  }
}
