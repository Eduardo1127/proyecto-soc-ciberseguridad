"""Orquestador del pipeline ELT de Ciberseguridad / SOC Analytics."""

from src.generate_soc_data import generate_all
from src.elt_soc import run_elt


def main() -> None:
    generate_all()
    counts = run_elt()
    print("Pipeline SOC completado:", counts)


if __name__ == "__main__":
    main()
