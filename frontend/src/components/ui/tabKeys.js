// Arrow-key navigation for a row of role="tab" buttons (ARIA tab pattern).
// Returns the id to move to, or null when the key is not an arrow key or there are no tabs.
export function nextTabId(tabIds, currentId, key) {
  if (key !== 'ArrowRight' && key !== 'ArrowLeft') return null
  if (tabIds.length === 0) return null
  const currentIndex = tabIds.indexOf(currentId)
  const step = key === 'ArrowRight' ? 1 : -1
  return tabIds[(currentIndex + step + tabIds.length) % tabIds.length]
}
