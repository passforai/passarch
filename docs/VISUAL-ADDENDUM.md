# Passarch Visual & Accessibility Addendum

Passarch inherits the PassForAI **Quiet Observatory** design system (`#FAF9F6` paper light / `#0B0D10` ink dark, `1px` architectural hairlines, no plastic card stacks, no glowing neon gradients, WCAG 2.1 AA contrast) with three data-visualization extensions specifically for security dashboards:

1. **Brand Accents vs. Dedicated Semantic Status Tokens**:
   - PassForAI `P2` palette (`#0077B6`, `#00A896`, `#F9A03F`, `#EF476F`) is reserved for structural brand accents (masthead dot, focus rings, active tab underlines).
   - Risk severities use dedicated high-contrast semantic tokens (`--status-safe`, `--status-warn`, `--status-high`, `--status-crit`, `--status-info`) calibrated for both light and dark modes.
2. **Colorblind-Safe Dual Encoding**:
   - Color is never the sole carrier of risk meaning. Every severity badge pairs color with a distinct geometric marker (`▲` Critical, `◆` High, `■` Medium/Elevated, `●` Low/Safe, `○` Info) and explicit text label.
3. **User-Pasted CJK Font Fallback**:
   - Because users may paste arbitrary Chinese filenames or server labels into the Offline Inspector, the font stack explicitly pairs self-hosted Latin/UI typography with system CJK fallbacks (`"Taipei Sans TC", "Noto Sans TC", "Microsoft JhengHei", system-ui, sans-serif`) without triggering any external font CDN fetches.
