import { redirect } from "next/navigation";

/** Grants live on Access, next to the form that makes them. */
export default function GrantsPage(): never {
  redirect("/access");
}
