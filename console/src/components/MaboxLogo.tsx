import { cn } from "@/lib/utils";

interface MaboxLogoProps {
  size?: number;
  /** "badge" renders the inverted black tile with white openma mark; "mark" renders the bare mark. */
  variant?: "badge" | "mark";
  className?: string;
}

/**
 * Canonical OpenMA-family mark for mabox, using the exact geometry of
 * open-managed-agents/apps/docs/public/favicon.svg (64×64, rx=14) and
 * @openma/common's openma-logo-mark.svg, inverted to black background + white mark.
 */
export function MaboxLogo({ size = 20, variant = "badge", className }: MaboxLogoProps) {
  if (variant === "mark") {
    return (
      <svg
        width={size}
        height={size}
        viewBox="240 244 548 454"
        role="img"
        aria-label="mabox"
        className={cn("shrink-0", className)}
        xmlns="http://www.w3.org/2000/svg"
      >
        <g fill="currentColor">
          <path d="M279 363H346C356 363 363 371 363 381V397C363 407 356 414 346 414H320C312 414 308 419 308 427V620C308 628 313 633 321 633H349C357 633 363 640 363 648V665C363 675 355 683 345 683H279C265 683 254 672 254 658V388C254 374 265 363 279 363Z" />
          <path d="M748 363H681C671 363 666 371 666 381V397C666 407 673 414 683 414H708C716 414 720 419 720 427V620C720 628 715 633 707 633H680C671 633 666 640 666 648V665C666 675 674 683 684 683H748C762 683 773 672 773 658V388C773 374 762 363 748 363Z" />
          <path d="M500 258C496 258 491 260 488 264C486 267 485 271 485 275V343C485 351 491 357 499 357H575C583 357 587 348 581 342L507 264C505 261 503 258 500 258Z" />
          <circle cx="535" cy="520" r="42" />
        </g>
      </svg>
    );
  }

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      role="img"
      aria-label="mabox"
      className={cn("shrink-0", className)}
      xmlns="http://www.w3.org/2000/svg"
    >
      <rect width="64" height="64" rx="14" fill="#000000" />
      <g transform="translate(8 12) scale(.088) translate(-240 -244)" fill="#ffffff">
        <path d="M279 363H346C356 363 363 371 363 381V397C363 407 356 414 346 414H320C312 414 308 419 308 427V620C308 628 313 633 321 633H349C357 633 363 640 363 648V665C363 675 355 683 345 683H279C265 683 254 672 254 658V388C254 374 265 363 279 363Z" />
        <path d="M748 363H681C671 363 666 371 666 381V397C666 407 673 414 683 414H708C716 414 720 419 720 427V620C720 628 715 633 707 633H680C671 633 666 640 666 648V665C666 675 674 683 684 683H748C762 683 773 672 773 658V388C773 374 762 363 748 363Z" />
        <path d="M500 258C496 258 491 260 488 264C486 267 485 271 485 275V343C485 351 491 357 499 357H575C583 357 587 348 581 342L507 264C505 261 503 258 500 258Z" />
        <circle cx="535" cy="520" r="42" />
      </g>
    </svg>
  );
}
