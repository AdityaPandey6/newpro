import { render, screen } from "@testing-library/react";
import App from "./App";

test("renders the NIDS command center dashboard", () => {
  render(<App />);
  expect(
    screen.getByRole("heading", {
      name: /network intrusion detection command center/i,
    }),
  ).toBeInTheDocument();
  expect(screen.getByText(/^local feed$/i)).toBeInTheDocument();
});
