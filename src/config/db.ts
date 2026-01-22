import mongoose from "mongoose";

export async function connectToDB() {
  try {
    await mongoose.connect(process.env.MONGO_URI!);
    console.log("Mongo connection is successful");
  } catch (error) {
    console.error("Mongo connection error!");
    process.exit(1);
  }
}
