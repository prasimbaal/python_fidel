"""Interactive, one-time bootstrap for the first organization owner."""
from getpass import getpass

from .database import create_bootstrap_engine, create_session_factory
from .services import ResourceConflict, create_initial_owner


def main() -> None:
    organization_name = input("Organization name: ").strip()
    email = input("Owner email: ").strip()
    password = getpass("Owner password (minimum 12 characters): ")
    confirmation = getpass("Confirm owner password: ")
    if password != confirmation:
        raise ValueError("The password confirmation does not match")

    engine = create_bootstrap_engine()
    try:
        factory = create_session_factory(engine)
        with factory.begin() as session:
            organization_id = create_initial_owner(
                session,
                organization_name=organization_name,
                email=email,
                password=password,
            )
    except ResourceConflict as error:
        raise SystemExit(str(error)) from error
    finally:
        engine.dispose()
    print(f"Created the initial organization owner for {organization_id}.")


if __name__ == "__main__":
    main()
