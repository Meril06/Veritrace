/**
 * Untitled UI base components, ported to Tailwind v3 and the Patchwork dark tokens.
 * Button, Badge, FeaturedIcon, Avatar, ProgressBar, Toggle, Tooltip, Input, EmptyState.
 */
import { ReactNode } from "react";
import {
  Button as AriaButton, Input as AriaInput, Label, Switch, Text, TextField, Tooltip as AriaTooltip, TooltipTrigger,
  ProgressBar as AriaProgress, Link as AriaLink,
  type ButtonProps as AriaButtonProps, type LinkProps as AriaLinkProps,
} from "react-aria-components";
import { Icon } from "../../brand";

export const cx = (...a: (string | false | null | undefined)[]) => a.filter(Boolean).join(" ");

/* ---------------------------------------------------------------- Button */
type Color = "primary" | "secondary" | "tertiary" | "link-color" | "primary-destructive" | "secondary-color";
type Size = "sm" | "md" | "lg" | "xl";
const BTN_BASE = "group relative inline-flex h-max cursor-pointer items-center justify-center whitespace-nowrap font-semibold outline-none transition duration-150 ease-surface focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-pri disabled:cursor-not-allowed disabled:opacity-50";
const BTN_SIZE: Record<Size, string> = {
  sm: "gap-1 rounded-lg px-3 py-2 text-[13px]", md: "gap-1.5 rounded-lg px-3.5 py-2.5 text-sm", lg: "gap-1.5 rounded-lg px-4 py-2.5 text-[15px]", xl: "gap-2 rounded-lg px-[18px] py-3 text-[15px]",
};
const BTN_COLOR: Record<Color, string> = {
  primary: "bg-pri text-on-pri hover:bg-[#a3e6c8] hover:-translate-y-px active:translate-y-0",
  secondary: "bg-transparent text-on ring-1 ring-inset ring-outline hover:bg-s4 hover:ring-pri",
  "secondary-color": "bg-pri/10 text-pri ring-1 ring-inset ring-pri/40 hover:bg-pri/20",
  tertiary: "bg-transparent text-on-var hover:bg-s4 hover:text-on",
  "link-color": "!p-0 text-pri hover:text-ok hover:underline underline-offset-4",
  "primary-destructive": "bg-err-c text-on-err-c ring-1 ring-inset ring-err/40 hover:bg-[#b3121c]",
};
interface BtnProps { color?: Color; size?: Size; iconLeading?: string; iconTrailing?: string; loading?: boolean; className?: string; children?: ReactNode }

export function Button({ color = "primary", size = "md", iconLeading, iconTrailing, loading, className, children, isDisabled, ...rest }: BtnProps & AriaButtonProps) {
  return (
    <AriaButton {...rest} isDisabled={isDisabled || loading} className={cx(BTN_BASE, BTN_SIZE[size], BTN_COLOR[color], className)}>
      {loading ? <span className="uv-spin !h-4 !w-4" aria-hidden="true" /> : iconLeading && <Icon name={iconLeading} size={size === "sm" ? 16 : 18} />}
      {children}
      {iconTrailing && !loading && <Icon name={iconTrailing} size={size === "sm" ? 16 : 18} />}
    </AriaButton>
  );
}

export function LinkButton({ color = "primary", size = "md", iconLeading, iconTrailing, className, children, ...rest }: Omit<BtnProps, "loading"> & AriaLinkProps) {
  return (
    <AriaLink {...rest} className={cx(BTN_BASE, BTN_SIZE[size], BTN_COLOR[color], "no-underline hover:no-underline", className)}>
      {iconLeading && <Icon name={iconLeading} size={18} />}
      {children as ReactNode}
      {iconTrailing && <Icon name={iconTrailing} size={18} />}
    </AriaLink>
  );
}

/* ----------------------------------------------------------------- Badge */
type BadgeColor = "gray" | "brand" | "success" | "warning" | "error";
const BADGE: Record<BadgeColor, string> = {
  gray: "bg-s4 text-on-var ring-line", brand: "bg-pri/10 text-pri ring-pri/30", success: "bg-ok-c/60 text-ok ring-pri/30",
  warning: "bg-clay-tint text-acc-soft ring-acc/50", error: "bg-err-c/60 text-on-err-c ring-err/40",
};
export function PillBadge({ color = "gray", dot, icon, children, className }: { color?: BadgeColor; dot?: boolean; icon?: string; children: ReactNode; className?: string }) {
  return (
    <span className={cx("inline-flex w-max items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-semibold ring-1 ring-inset", BADGE[color], className)}>
      {dot && <i aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-current" />}
      {icon && <Icon name={icon} size={14} />}
      {children}
    </span>
  );
}

/* ----------------------------------------------------------- FeaturedIcon */
export function FeaturedIcon({ name, tone = "brand", size = "md" }: { name: string; tone?: "brand" | "warning" | "gray"; size?: "sm" | "md" | "lg" }) {
  const box = { sm: "h-8 w-8", md: "h-10 w-10", lg: "h-12 w-12" }[size];
  const c = { brand: "bg-pri/12 text-pri ring-pri/30", warning: "bg-acc/15 text-acc-soft ring-acc/40", gray: "bg-s4 text-on-var ring-line" }[tone];
  return <span className={cx("inline-flex shrink-0 items-center justify-center rounded-[10px] ring-1 ring-inset", box, c)}><Icon name={name} size={size === "lg" ? 24 : 20} /></span>;
}

/* ---------------------------------------------------------------- Avatar */
export function Avatar({ name, size = 40 }: { name: string; size?: number }) {
  const initial = name.trim().charAt(0).toUpperCase() || "?";
  return (
    <span aria-hidden="true" className="inline-flex shrink-0 items-center justify-center rounded-full bg-pri-c font-display font-bold text-on-pri-c ring-2 ring-pri/40"
      style={{ width: size, height: size, fontSize: size * 0.42 }}>{initial}</span>
  );
}

/* ----------------------------------------------------------- ProgressBar */
export function ProgressBar({ value, label, tone = "brand" }: { value: number; label?: string; tone?: "brand" | "warning" }) {
  return (
    <AriaProgress value={Math.max(0, Math.min(100, value))} aria-label={label ?? "Progress"} className="w-full">
      {({ percentage }) => (
        <div className="h-2 w-full overflow-hidden rounded-full bg-s5">
          <div className={cx("h-full rounded-full transition-[width] duration-700 ease-surface", tone === "warning" ? "bg-acc" : "bg-pri")} style={{ width: `${percentage}%` }} />
        </div>
      )}
    </AriaProgress>
  );
}

/* ---------------------------------------------------------------- Toggle */
export function Toggle({ label, hint, isSelected, onChange }: { label: string; hint?: string; isSelected?: boolean; onChange?: (v: boolean) => void }) {
  return (
    <Switch isSelected={isSelected} onChange={onChange} className="group flex cursor-pointer items-start gap-3 outline-none">
      <span className="mt-0.5 flex h-5 w-9 shrink-0 items-center rounded-full bg-s5 p-0.5 ring-1 ring-inset ring-line transition duration-200 group-data-[selected]:bg-pri-c group-data-[selected]:ring-pri group-data-[focus-visible]:outline group-data-[focus-visible]:outline-2 group-data-[focus-visible]:outline-offset-2 group-data-[focus-visible]:outline-pri">
        <span className="h-4 w-4 rounded-full bg-on-var shadow transition duration-200 group-data-[selected]:translate-x-4 group-data-[selected]:bg-pri" />
      </span>
      <span className="text-sm"><span className="block font-semibold text-on">{label}</span>{hint && <span className="block text-on-var">{hint}</span>}</span>
    </Switch>
  );
}

/* --------------------------------------------------------------- Tooltip */
export function Tip({ text, children }: { text: string; children: ReactNode }) {
  return (
    <TooltipTrigger delay={250} closeDelay={80}>
      {children}
      <AriaTooltip offset={8} className="z-50 max-w-[260px] rounded-lg bg-s5 px-3 py-2 text-xs font-medium text-on shadow-lg ring-1 ring-line">{text}</AriaTooltip>
    </TooltipTrigger>
  );
}

/* ----------------------------------------------------------------- Input */
export function InputField({ label, hint, icon, value, onChange, placeholder, type = "text", name }: {
  label?: string; hint?: string; icon?: string; value?: string; onChange?: (v: string) => void; placeholder?: string; type?: string; name?: string;
}) {
  return (
    <TextField value={value} onChange={onChange} type={type} name={name} className="flex w-full flex-col gap-1.5">
      {label && <Label className="!mb-0 text-sm font-medium text-on">{label}</Label>}
      <div className="relative">
        {icon && <span className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-outline"><Icon name={icon} size={18} /></span>}
        <AriaInput placeholder={placeholder} className={cx("!w-full !rounded-lg !bg-s0 !py-2.5 text-sm shadow-sm", icon ? "!pl-10" : "")} />
      </div>
      {hint && <Text slot="description" className="text-[13px] text-on-var">{hint}</Text>}
    </TextField>
  );
}

/* ----------------------------------------------------------- Empty state */
export function EmptyState({ icon = "inbox", title, children, action }: { icon?: string; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-3 rounded-2xl border border-dashed border-line bg-s2 px-6 py-10 text-center">
      <FeaturedIcon name={icon} size="lg" />
      <h3 className="text-lg">{title}</h3>
      {children && <p className="max-w-[44ch] text-sm">{children}</p>}
      {action}
    </div>
  );
}
