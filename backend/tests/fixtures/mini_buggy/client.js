export function collectPairs(leftItems, rightItems) {
  const pairs = [];
  for (const left of leftItems) {
    for (const right of rightItems) {
      pairs.push([left, right]);
    }
  }
  return pairs;
}
