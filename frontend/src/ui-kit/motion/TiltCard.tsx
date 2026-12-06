import { HTMLAttributes, ReactNode, PointerEvent } from "react";
import { motion, useMotionValue, useReducedMotion, useSpring, useTransform } from "framer-motion";

/**
 * A flat card that leans toward the pointer (3D tilt, no light or shadow effects) and lifts on hover.
 * Same idea as React Bits' TiltedCard, written for cards that hold content instead of an image.
 */
export function TiltCard({ children, className = "", max = 5, lift = 4, ...rest }:
  { children: ReactNode; className?: string; max?: number; lift?: number } & Omit<HTMLAttributes<HTMLDivElement>, "onDrag" | "onDragStart" | "onDragEnd" | "onAnimationStart">) {
  const reduce = useReducedMotion();
  const px = useMotionValue(0);
  const py = useMotionValue(0);
  const spring = { stiffness: 220, damping: 22, mass: 0.6 };
  const rotateX = useSpring(useTransform(py, [-0.5, 0.5], [max, -max]), spring);
  const rotateY = useSpring(useTransform(px, [-0.5, 0.5], [-max, max]), spring);
  if (reduce) return <div className={className} {...rest}>{children}</div>;
  const move = (e: PointerEvent<HTMLDivElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    px.set((e.clientX - r.left) / r.width - 0.5);
    py.set((e.clientY - r.top) / r.height - 0.5);
  };
  const leave = () => { px.set(0); py.set(0); };
  return (
    <motion.div className={className} style={{ rotateX, rotateY, transformPerspective: 900 }} whileHover={{ y: -lift }}
      transition={{ type: "spring", stiffness: 300, damping: 24 }} onPointerMove={move} onPointerLeave={leave} {...rest}>
      {children}
    </motion.div>
  );
}
