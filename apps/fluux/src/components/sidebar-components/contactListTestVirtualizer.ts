// @scope.file app.components.sidebar_components.contact_list_test_virtualizer
// @hash sha256:2ef6860f71d81eba
// Provide a zero-layout test double for @tanstack/react-virtual's useVirtualizer that renders every supplied ContactList row so unit tests can exercise row subscriptions and request actions without browser viewport geometry.

// Unit tests here own row subscriptions and request actions, not layout. Render
// all supplied rows without a viewport; long-pickers.ts owns real windowing,
// measured geometry, keyboard reveal and row-unmount behavior in both browsers.
export function useVirtualizer(options: { count: number; getItemKey: (index: number) => string | number }) {
  return {
    getVirtualItems: () => Array.from({ length: options.count }, (_, index) => ({
      key: options.getItemKey(index), index, start: 0,
    })),
    getTotalSize: () => 0,
    measureElement: () => {},
    scrollToIndex: () => {},
  }
}
