// Small self-contained C++ example: virtuals, a template, exceptions, std::vector.
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

class Animal {
  protected:
    std::string name_;

    explicit Animal(std::string name) : name_(std::move(name)) {}

  public:
    virtual ~Animal() = default;
    virtual std::string speak() const = 0;
    virtual int legs() const = 0;
    const std::string &name() const { return name_; }
};

class Dog : public Animal {
    int age_;

  public:
    Dog(std::string name, int age) : Animal(std::move(name)), age_(age) {
        if (age < 0) {
            throw std::invalid_argument("age must not be negative");
        }
    }
    std::string speak() const override { return "Woof"; }
    int legs() const override { return 4; }
    int age() const { return age_; }
    void birthday() { ++age_; }
};

template <typename T>
T add_one(T value) {
    return value + 1;
}

int main() {
    Dog rex("Rex", 3);
    rex.birthday();

    std::vector<Animal *> animals;
    animals.push_back(&rex);
    for (const Animal *animal : animals) {
        std::cout << animal->name() << " says " << animal->speak() << " (" << animal->legs()
                  << " legs), age " << rex.age() << "\n";
    }

    std::cout << "add_one(41) = " << add_one(41) << "\n";
    std::cout << "add_one(1.5) = " << add_one(1.5) << "\n";

    try {
        Dog bad("Bad", -1);
        std::cout << "unexpected: no exception for negative age\n";
        return 1;
    } catch (const std::invalid_argument &e) {
        std::cout << "caught invalid_argument: " << e.what() << "\n";
    }

    std::vector<int> values{10, 20, 30};
    try {
        std::cout << "values.at(5) = " << values.at(5) << "\n";
        return 1;
    } catch (const std::out_of_range &e) {
        std::cout << "caught out_of_range: " << e.what() << "\n";
    }

    if (rex.speak() != "Woof" || rex.legs() != 4 || rex.age() != 4 || add_one(41) != 42) {
        return 1;
    }
    return 0;
}
