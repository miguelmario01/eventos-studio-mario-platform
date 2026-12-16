import { ReactNode, useState } from "react";
import "./WeddingEnvelope.css";

type WeddingEnvelopeProps = {
  children: ReactNode;
  onOpen?: () => void;
};

/**
 * Envelope fotográfico de casamento em camadas.
 * O convite continua a ser conteúdo React dinâmico passado em children.
 * A aba e o lacre são imagens separadas; o lacre não participa na animação.
 */
export default function WeddingEnvelope({ children, onOpen }: WeddingEnvelopeProps) {
  const [opened, setOpened] = useState(false);

  const handleOpen = () => {
    if (opened) return;
    setOpened(true);
    onOpen?.();
  };

  return (
    <section className={`wedding-envelope-gate ${opened ? "is-opening" : ""}`}>
      <div className="wedding-envelope-scene" aria-label="Envelope de casamento">
        <img
          className="wedding-envelope-base"
          src="/assets/envelopes/wedding-envelope-base.jpg"
          alt=""
          draggable={false}
        />
        <div className="wedding-envelope-letter">{children}</div>
        <img
          className="wedding-envelope-flap"
          src="/assets/envelopes/wedding-envelope-flap-crop.png"
          alt=""
          draggable={false}
        />
        <button
          type="button"
          className="wedding-envelope-seal"
          aria-label="Tocar no lacre para abrir o convite"
          onClick={handleOpen}
          disabled={opened}
        >
          <img
            src="/assets/envelopes/wedding-envelope-seal-crop.png"
            alt=""
            draggable={false}
          />
        </button>
      </div>
    </section>
  );
}
